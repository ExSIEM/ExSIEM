# ExSIEM Unified License Agreement (ULA)

**Publisher:** Stump Industries, LLC
`Copyright (C) 2019-2026 Stump Industries, LLC`

**ULA Version 2.0** · Effective on the Order Form date

*Version 2.0 follows ExSIEM's relicensing from the GNU GPL, version 2 to the GNU
Affero GPL, version 3. Version 1.0 referred to the GPLv2.*

---

## 0. Read this first: you probably do not need this agreement

ExSIEM is, and remains, free software under the **GNU Affero General Public
License, version 3** (`AGPL-3.0-only`, [`LICENSE`](LICENSE)). Every feature works
with no key, forever, including running ExSIEM for your own organisation and for
your clients.

**This ULA is an alternative offer, not a restriction on the AGPLv3.** Nothing in
this document takes away, narrows, or adds conditions to any right the AGPLv3
grants you. If you never sign a ULA, you lose nothing you have today.

**If you run a single tenant — your own organisation — stop here.** You need
nothing from this document. Every feature works, at any scale, with no key, no
support subscription and no capacity to buy. That is true today and this
Agreement does not change it.

You would take a ULA for exactly two reasons:

1. **To run or offer ExSIEM — modified, as a network service for third
   parties, or embedded in your own offering — without the AGPLv3's copyleft
   and network-source obligations** — the grant in §3. Under the AGPLv3, a
   modified version that others use over a network must offer them its complete
   source (AGPLv3 §13); this Agreement is how you operate one without doing so.
2. **To buy supported ExSIEM** — a contractual support relationship, with
   response commitments and a limited warranty, which the AGPLv3 explicitly
   does not provide (AGPLv3 §§15–16 disclaim all warranty).

Everything below applies **only between Stump Industries, LLC and a Licensee who
has signed an Order Form.** It binds nobody else.

---

## 1. Definitions

| Term | Meaning |
|---|---|
| **Agreement** | This ULA together with the Order Form that references it. |
| **Licensee** | The legal entity named on the Order Form. |
| **Software** | ExSIEM as published by Stump Industries, LLC, in source or built form, including Updates supplied under §5. |
| **Tenant** | A tenant record in the Software's multi-tenancy model — an isolated workspace with its own users, data, detections and retention, identified by a `tenant_id`. |
| **Default Tenant** | The single tenant a fresh installation creates for the operator's own organisation. |
| **Additional Tenant** | Any Tenant beyond the Default Tenant, whether created through the UI, the API, an import, or automation. |
| **Licensed Tenant Capacity** | The number of Additional Tenants stated on the Order Form. |
| **MSSP Use** | Operating the Software to deliver security monitoring, detection, or response services to one or more third parties. |
| **AGPLv3** | The GNU Affero General Public License, version 3, under which Stump Industries, LLC publishes the Software ([`LICENSE`](LICENSE)). |
| **Deployment** | One installation of the Software under Licensee's control, whether a single node or a cluster. |
| **Support Access Grant** | The short-lived, signed, audit-logged consent record described in §6.3. |
| **Order Form** | The commercial document stating Licensed Tenant Capacity, Support Tier, term, and fees. |

---

## 2. The two licensing tracks

The same Software is offered on two tracks. Licensee chooses; the choice is not
exclusive over time and may be changed at renewal.

### 2.1 The AGPLv3 track (free, always available)

Available to everyone, including Licensee, with no agreement and no fee. Grants
the right to run, study, modify and redistribute the Software, **including
multi-tenant operation and including running it for clients**, subject to the
AGPLv3's own conditions — principally that modified versions Licensee conveys to
others stay under the AGPLv3 with corresponding source made available (AGPLv3
§§4–6); that a modified version which users interact with remotely over a
network prominently offers those users its corresponding source (AGPLv3 §13);
and that the Software carries **no warranty of any kind** (AGPLv3 §§15–16).
Running the Software **unmodified** — for any purpose and any number of Tenants —
triggers none of the source obligations.

### 2.2 The ULA track (this agreement)

Grants the rights in §3 free of the AGPLv3's copyleft and network-source
conditions, plus the
Support in §6 and the limited warranty in §8, in exchange for the fees on the
Order Form and the tenant scope in §4.

**Honest statement of what the ULA does not do.** Because the Software is also
published under the AGPLv3, this Agreement cannot and does not stop anyone —
including Licensee — from operating any number of Tenants under the AGPLv3
instead. §4 defines the scope of *this Agreement's* grant and the basis on which
it is priced. It is not a claim that multi-tenancy is unavailable elsewhere.

---

## 3. MSSP grant and network-service rights

Subject to payment of the fees and to §4, Stump Industries, LLC grants Licensee a
non-exclusive, non-transferable, worldwide right, for the term on the Order Form,
to:

- **(a)** install and operate the Software in Licensee's Deployments;
- **(b)** engage in **MSSP Use** — operate the Software to deliver security
  services to third parties, including hosting Tenants on those parties' behalf;
- **(c)** modify the Software for Licensee's own operation and deployment, and
  **retain those modifications privately**, notwithstanding the AGPLv3 conditions
  that would otherwise apply — in particular, **without** offering the
  Corresponding Source of the modified Software to users who interact with it
  remotely over a network (AGPLv3 §13);
- **(d)** permit Licensee's clients and other users to access the Software, and
  the Tenants Licensee operates for them, through the Software's own interfaces
  or through Licensee's own interfaces built on it;
- **(e)** combine or embed the Software with Licensee's own software and
  services and operate the combined work under (a)–(d), without the AGPLv3
  requiring Licensee to release the source of the combined work or of
  Licensee's own software.

**Not granted.** This Agreement does not grant the right to sublicense,
redistribute, resell, or otherwise convey the Software itself (as distinct from
services delivered using it), or to remove or alter the attribution and copyright
notices the Software displays. Conveying copies of the Software remains available
to Licensee under the AGPLv3 track on the AGPLv3's terms, or under a separate
written agreement with Stump Industries, LLC.

**3.1 Provenance of the grant.** Stump Industries, LLC grants §3 only in respect
of the Software as it publishes it, and represents that it holds or has been
granted the rights necessary to do so. Every contribution to the Software carries
an inbound grant permitting Stump Industries to license it on both tracks
(`LICENSING.md` → *Contributions*; `CONTRIBUTING.md` → *License of
contributions*), and as at ULA 2.0 every commit in the repository was authored by
Stump Industries or an agent acting on its behalf.

The copyleft relief in §3(c) therefore covers **the Software as published by
Stump Industries**. It does not, and cannot, extend to third-party components the
Software depends on but does not include — those keep their own licences — nor to
code a Licensee obtains from anywhere other than Stump Industries. A dual-license
that grants relief in code its publisher does not own grants nothing; this clause
exists so that this one does not pretend otherwise.

---

## 4. Tenant scope

**4.1 The Default Tenant is unrestricted, and free.** The grant in §3 covers the
Default Tenant at no additional charge, and covers it **in full**:

- **every feature of the Software**, with no module, capability or integration
  held back — there is no "enterprise edition" to buy into;
- **no limit** on users, roles, agents, log sources, events per second, ingest
  volume, retention, detections, or data;
- **no Support requirement.** Support under §6 is optional even for a Licensee.
  Operating the Default Tenant does not require a Support Tier, a Support Access
  Grant, or any contact with Stump Industries, LLC;
- **no Licensed Tenant Capacity requirement**, because the Default Tenant is not
  an Additional Tenant.

An operator running one tenant — their own organisation, at any scale — needs
nothing from this Agreement at all. They may run the Software indefinitely under
the AGPLv3 track (§2.1), for free, with every feature, and never speak to us.

**4.2 Every Additional Tenant requires Licensed Tenant Capacity.** Under this
Agreement, creating or operating any Tenant beyond the Default Tenant requires
Licensed Tenant Capacity sufficient to cover it. Capacity is stated on the Order
Form and is counted as the **peak number of Additional Tenants in existence at
any point** during a billing period — not an average, and not a count of active
users.

**4.3 A Tenant counts whichever way it was created.** UI, REST API, CSV import,
onboarding, migration and automation all create Tenants that count identically.

**4.4 Exceeding capacity is a true-up, not a breach.** If peak Additional Tenants
exceed Licensed Tenant Capacity, Licensee will report it at the next renewal or
within 30 days of discovery, whichever is sooner, and pay the difference at the
Order Form rate, pro-rated. Overage is not by itself grounds for termination and
does not suspend Support.

**4.5 Non-production Tenants.** Tenants used solely for development, testing,
staging, training or disaster-recovery standby do not consume Licensed Tenant
Capacity, provided they carry no production client data and deliver no service to
a third party.

---

## 5. Updates

Licensee receives all Updates published during the term, on the same terms as the
Software. Updates are made available through the same public channels as the
AGPLv3 release; there is no separate "licensed build". Stump Industries, LLC does
not ship a build that behaves differently because a ULA exists — see §7.

---

## 6. Support

Support is part of this Agreement, at the Support Tier stated on the Order Form.

### 6.1 What Support covers

- Diagnosis of defects in the Software as published.
- Guidance on installation, upgrade, sizing, tuning, and cluster operation.
- Assistance with detection content, parsers, correlation rules and SOAR
  playbooks shipped with the Software.
- Escalation of confirmed defects into the product backlog, with a tracking
  reference Licensee can follow.

### 6.2 What Support does not cover

Third-party software and infrastructure; Licensee's own modifications, except to
the extent needed to determine whether a defect is in the Software as published;
bespoke development; security operations performed on Licensee's behalf; and
incidents in Licensee's environment that do not implicate the Software.

### 6.3 How Support reaches a Deployment

Stump Industries, LLC has **no standing access** to any Deployment. Where a
support matter needs someone to look at a live install, Licensee grants a
**Support Access Grant** from **Platform → Support Access** (`/license`) or by
setting `EXSIEM_LICENSE_KEY`. That grant:

- requires a superadmin to activate it;
- is cryptographically signed and **always expires — 7 days maximum**;
- is written to the durable audit log as `support_access_granted`, with
  revocation recorded as `support_access_revoked` and a refused key as
  `support_access_rejected`;
- can be ended early by Licensee at any time, from the same page;
- **unlocks no functionality**, because no functionality is gated.

A Support Access Grant is a consent record, not a licence key, and it is the only
key the Software issues. Support obligations under this Agreement do not depend
on one existing.

### 6.4 Response targets

Targets are stated on the Order Form and are measured from Licensee's report to a
substantive human response, during the coverage window purchased. They are
response commitments, not resolution commitments.

---

## 7. No enforcement in the Software

**The Software does not police this Agreement.** There is no licence check, no
tenant-count gate, no activation step, no trial clock, and no telemetry reporting
Tenant counts to Stump Industries, LLC. A Deployment with no key and a hundred
Tenants runs exactly as one with a ULA does.

This is a deliberate and durable property of the product, enforced in its own
test suite: a fresh install is proven to need no key at any point, the licence
middleware is a documented pass-through, and no client or server file may present
an activation wall.

Compliance with §4 is therefore **contractual and self-reported**. Licensee will
keep reasonable records of peak Additional Tenants and, on not less than 30 days'
notice and not more than once in any 12 months, provide a written statement of
those counts. There is no audit right of access to Licensee's systems or data.

---

## 8. Limited warranty

For the term, Stump Industries, LLC warrants that the Software will perform
substantially in accordance with its published documentation. Licensee's
exclusive remedy for breach of this warranty is, at Stump Industries' option,
correction of the defect or a refund of fees paid for the affected period.

**This warranty exists only on the ULA track.** The AGPLv3 track carries no
warranty at all (AGPLv3 §§15–16), and the Software's in-app notice says so.

The Software is a security tool. It is **not warranted to detect every threat, to
be free of false positives or false negatives, or to satisfy any regulatory
obligation**, and no statement in this Agreement should be read as a guarantee of
security outcomes.

---

## 9. Licensee data

Logs, events, cases and configuration ingested into or created in the Software
remain Licensee's, and Licensee's clients' as between them. Stump Industries, LLC
claims no rights in them and does not receive them. Community threat-intelligence
sharing is **opt-in** and can be turned off at any time.

Where a Support Access Grant is active, Stump Industries personnel may see data
visible in the Deployment for the duration of that grant, for the purpose of the
support matter, and will treat it as Licensee's confidential information.

---

## 10. Fees, term and renewal

Fees, term, and Licensed Tenant Capacity are on the Order Form. The term renews
only by agreement. Fees are non-refundable except under §8.

---

## 11. Limitation of liability

To the maximum extent permitted by law, neither party is liable for indirect,
incidental, special, consequential or punitive damages, or for lost profits,
revenue or data, arising out of this Agreement. Each party's total aggregate
liability is limited to the fees paid by Licensee under the Order Form in the 12
months preceding the claim.

Nothing in this section limits liability that cannot be limited by law.

---

## 12. Termination and what happens after

Either party may terminate for material breach not cured within 30 days of
written notice. On expiry or termination:

- the grant in §3, the Support in §6, and the warranty in §8 end;
- **Licensee's AGPLv3 rights are unaffected and continue.** The Software does not
  stop working, no data is locked, and no key expires — because none was ever
  required. Licensee simply returns to the AGPLv3 track described in §2.1, with
  the AGPLv3's conditions (including, for a modified version users interact
  with over a network, the §13 source offer) and its absence of warranty.

There is no exit event to plan for beyond that. It is a property of publishing
the Software under the AGPLv3, and it is intended.

---

## 13. General

This Agreement, with the Order Form, is the entire agreement on its subject and
supersedes prior discussions. It is governed by the laws of the State of
Licensee's or Publisher's jurisdiction as stated on the Order Form. If any
provision is unenforceable, the rest stands. Neither party may assign without the
other's consent, except to a successor in interest.

**Order of precedence.** Where the Order Form and this ULA conflict, the Order
Form controls. Where this ULA and the AGPLv3 appear to conflict as to any copy
Licensee obtained under the AGPLv3, **the AGPLv3 controls for that copy** — this
Agreement adds an alternative offer and never subtracts from AGPLv3 rights.

---

## 14. Obtaining a ULA

**beta@exsiem.com** · <https://exsiem.com>

Licensing questions, including whether you need this at all, are answered
without obligation. For most self-hosting operators the answer is no.

---

*This document is a licence offer, not legal advice. Licensee should have counsel
review it before signing.*
