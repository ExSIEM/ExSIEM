# ExSIEM Licensing

**ExSIEM** — Security Information and Event Management Platform — is published
by **Stump Industries, LLC**.
`Copyright (C) 2019-2026 Stump Industries, LLC`

**ExSIEM is 100% free and open source.** The entire product — everything in this
repository, with the one exception below — is licensed under the **GNU Affero
General Public License, version 3 only** (SPDX `AGPL-3.0-only`; full text in
[`LICENSE`](LICENSE)). It is funded by optional paid services, not by
restricting the code.

ExSIEM is distributed in the hope that it will be useful, but WITHOUT ANY
WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A
PARTICULAR PURPOSE. See the GNU Affero General Public License (§§15–16) for more
details.

> Earlier releases of ExSIEM were published under the GNU GPL, version 2. A copy
> obtained under that licence keeps it; releases from the relicensing onward are
> AGPLv3.

## Your rights (AGPLv3)

At no charge, and **without needing anyone's approval**, you can:

- **Run** ExSIEM for any purpose — including commercial use, self-hosting it for
  your own organization, or running it for your clients. The AGPLv3 "explicitly
  affirms your unlimited permission to run the unmodified Program" (§2);
- **Study** the source code, which is public;
- **Modify** ExSIEM and adapt it to your needs;
- **Redistribute** it, including your modified versions, provided you keep them
  under the AGPLv3 and make the corresponding source available (the usual GPL
  "copyleft", AGPLv3 §§4–6).

There are no "enterprise-only" code modules and no feature gating in the
license. The AGPLv3 applies uniformly to the whole repository, apart from the
eBPF exception below.

## The network clause, in plain words

The AGPLv3 is the GPLv3 plus one clause, §13. It closes the gap where someone
could modify GPL software, run it as a service for other people, and never hand
anyone the source because nothing was ever "distributed".

**You must offer the source when both of these are true:**

1. you have **modified** ExSIEM, and
2. people **interact with your modified version over a network** — your MSSP
   clients logging into their tenants, customers of a hosted service built on
   it, anyone using its UI or API remotely.

Then your modified version must prominently offer those users the complete
corresponding source of *your* version, at no charge, from a network server
(a link in the UI to a public repository or a downloadable archive is the usual
way).

**What does not trigger it:**

- **Running ExSIEM unmodified** — for yourself, for your organization, or for
  clients, at any scale and with any number of tenants. §13 only applies "if you
  modify the Program". Pointing people at this repository is all an unmodified
  deployment ever needs.
- **Internal use.** Running ExSIEM — modified or not — only for your own
  organization never requires you to publish anything to the public. If you have
  modified it, the people §13 reaches are the people who use it: your own staff,
  who you may simply give the source.
- **Configuration and content.** Your settings, detection rules, parsers,
  playbooks, dashboards and the logs and events you ingest are not modifications
  of the program, and nothing in the AGPLv3 asks you to share them.
- **Talking to ExSIEM.** Your own software that only sends logs to ExSIEM or
  calls its API (scripts, integrations, other tools) is not made subject to the
  AGPLv3 by doing so. (ExSIEM's own agents are part of this repository and are
  AGPLv3 themselves.)

If the network clause is the part that does not fit your business, that is
exactly what the ULA is for.

## How the project is funded

Development is funded by **optional paid offerings**, not by license
restrictions:

- **ExSIEM Cloud** — a fully managed, hosted deployment, so you don't have to run
  the infrastructure yourself.
- **The ExSIEM ULA** ([`ULA.md`](ULA.md)) — a commercial agreement for operators
  who want to run or offer ExSIEM — including a modified version, as a network
  service, or embedded in their own offering — *without* the AGPLv3's copyleft
  and network-source obligations, and who want a supported relationship with a
  limited warranty.

Both are offered *alongside* the open-source software. Buying either is entirely
optional and changes nothing about the license of the code: ExSIEM itself remains
AGPLv3 for everyone, self-hosted, with every feature.

## The ULA is a second offer, not a restriction

`ULA.md` is a **dual-licensing** offer. The same code is available two ways:

| | AGPLv3 track | ULA track |
|---|---|---|
| Cost | Free | Order Form |
| Run it for your own org | Yes | Yes |
| Run it for clients (MSSP) | **Yes** | Yes |
| Multi-tenant | **Yes** | Yes, scoped by Licensed Tenant Capacity |
| Modify it and keep the changes private while others use it over a network | No — §13 requires offering them the source | **Yes** |
| Keep your modifications private when you convey copies | No — copyleft applies to what you convey | Conveying is not granted by the ULA |
| Support commitment | None | Yes, at the purchased tier |
| Warranty | **None** (AGPLv3 §§15–16) | Limited warranty |

Read the second column carefully, because it is the part vendors usually leave
vague: **multi-tenancy and MSSP use are already free under the AGPLv3.** The ULA
does not take that away and could not — AGPLv3 §10 forbids imposing "any further
restrictions on the exercise of the rights granted or affirmed under this
License", and §2 affirms the unlimited permission to run the unmodified program.
What the ULA sells is relief from the *copyleft and network-source* obligations
for an operator who wants to keep their modifications private, plus support and
a warranty the AGPLv3 disclaims.

### One tenant? You need none of this.

If you run a single tenant — your own organization, at any scale — you need
nothing from the ULA. **Every feature works, with no key, no support
subscription, and no capacity to buy.** No limit on users, agents, log sources,
events per second, retention or data. Run it forever, for free, and never speak
to us. The default tenant is explicitly unrestricted in `ULA.md` §4.1, and it is
unrestricted on the AGPLv3 track for the simple reason that the AGPLv3 does not
let anyone restrict it.

Within the ULA, that default tenant is included and each *additional* tenant
requires Licensed Tenant Capacity (`ULA.md` §4). That is the ULA's own scope and
pricing basis. It is not a claim that a second tenant is unavailable to an AGPLv3
user, and **nothing in the software enforces it** — see below.

## Nothing in the software checks any of this

There is still no licence check, no tenant-count gate, no activation step and no
trial clock, whether or not a ULA exists. A deployment with no key and a hundred
tenants runs exactly as one under a ULA does. ULA compliance is contractual and
self-reported (`ULA.md` §§4.4, 7); there is no audit right of access to your
systems.

This is enforced in the product's own test suite — `tests/no-license-wall.test.ts`,
`tests/fresh-install-no-license.test.ts` and `tests/license-support-only.test.ts`
all still pass, and a licensing document that contradicted them would fail
`tests/licensing-consistency.test.ts`.

## Support keys are optional, and are not a product tier

**You never need a key to run ExSIEM**, under either track. Support is
purchasable as part of the ULA (`ULA.md` §6), but buying it changes what you are
*owed*, not what the software will *do* — a ULA does not produce a different
build, and no key unlocks anything.

ExSIEM still issues exactly one kind of key: a short-lived **support access
grant**. If you ask for help and want someone to look at your install, you can
activate one
under **Platform → Support Access** in the sidebar (`/license`), or by setting
`EXSIEM_LICENSE_KEY` in `.env`. Activating requires superadmin. It is a consent
record — signed, always expiring (7 days maximum), and written to the durable
audit log as `support_access_granted`. It unlocks nothing, because there is
nothing gated to unlock.

That same page answers the question the grant creates: **is anyone able to see
this deployment right now, on whose behalf, and until when.** You can end a
grant early from there at any time — revocation is recorded as
`support_access_revoked`, and a refused key as `support_access_rejected`. A key
supplied through `EXSIEM_LICENSE_KEY` lives in the environment rather than the
database, so the page says so instead of offering a button that could not
remove it; clear the variable and restart.

If you never ask for help, you will never see one.

Earlier builds could mint `enterprise` / `professional` / `starter` / `airgap`
keys carrying `features`, `maxTenants` and `maxEps`. **Nothing in the product
ever read those fields**, so they promised entitlements the code did not
implement. They have been removed rather than left as decoration. A key of one of
those old types still verifies as authentic but now reports honestly as *no
active support grant*, which is what it always was in practice.

## In-app notice

On first use, the app shows a short notice restating that ExSIEM is free
software under the AGPLv3 and is provided without warranty, explaining the
network clause, and pointing at the ULA as an optional alternative. Accepting it
is an acknowledgment of the no-warranty disclaimer — it does not add any
restriction beyond the AGPLv3, and it does not enter you into the ULA.

## The one exception: the eBPF kernel program

The Linux kernel-telemetry program in `agent-addons/ebpf-linux/bpf/*.c` is
licensed under the **GNU GPL, version 2** (`SPDX-License-Identifier: GPL-2.0`)
and declares `LICENSE[] = "GPL"` to the kernel. That is not a choice: the kernel
only lets a BPF program call its GPL-only helpers if the program declares a
GPL-compatible licence, and the kernel's own licence is GPLv2. Everything else
in `agent-addons/ebpf-linux/` — the Go loader and the rest of the add-on — is
AGPLv3 like the rest of the repository.

## Contributions

Inbound contributions are accepted on these terms; [`CONTRIBUTING.md`](CONTRIBUTING.md)
→ *License of contributions* repeats them with the sign-off procedure.

> **Contributor license grant.** By submitting a contribution to ExSIEM, you:
>
> 1. **keep the copyright** in your contribution — nothing is assigned;
> 2. license your contribution to everyone under the **GNU Affero General Public
>    License, version 3 only** (`AGPL-3.0-only`), the same as the rest of the
>    project; and
> 3. additionally grant **Stump Industries, LLC** a perpetual, worldwide,
>    non-exclusive, royalty-free, irrevocable right to reproduce, modify,
>    distribute and sublicense your contribution under the AGPLv3 and under
>    Stump Industries' commercial terms, **including the ExSIEM ULA and any
>    successor to it**; and
> 4. confirm that you wrote the contribution or otherwise have the right to
>    submit it on these terms.

That third grant is not decoration. Dual licensing only works if the publisher
can license **every line** on both tracks. Without it, a contribution arrives
AGPLv3-only, and any ULA that granted copyleft relief over it would be granting
rights in code Stump Industries does not own — the standard way dual-licensing
projects end up with an agreement that quietly promises what it cannot deliver.

It takes nothing from the commons: the AGPLv3 grant stands independently and
permanently, so every contribution stays free software for everyone, including
its author, whatever happens commercially.

Every commit in this repository was authored by Stump Industries, LLC or an agent
acting on its behalf, so the relicensing from GPLv2 to AGPLv3 needed no outside
consent and there was nothing outstanding to relicense. The grant is there to
keep it that way.

## Detection logic adapted from other projects

The agentic-attack-framework rules in
`server/rules/pack15-agentic-attack-frameworks.ts` are native rewrites of
detection logic published by ThreatDefence at
<https://github.com/ThreatDefence/agentic-attack-detections> under the MIT
License. That licence asks that its notice travel with the material:

```
MIT License

Copyright (c) 2026 ThreatDefence Pty Ltd and contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## Questions

Licensing, the ULA, hosting and support: **beta@exsiem.com** ·
<https://exsiem.com>
