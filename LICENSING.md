# ExSIEM Licensing

**ExSIEM** is published by **Stump Industries, LLC**.
`Copyright (C) 2019-2026 Stump Industries, LLC`

**ExSIEM is 100% free and open source.** The entire product — everything in this
repository — is licensed under the **GNU General Public License, version 2**
(see [`LICENSE`](LICENSE)). It's a fully open-source product, funded by
optional paid services rather than by restricting the code.

## Your rights (GPLv2)

At no charge, and **without needing anyone's approval**, you can:

- **Run** ExSIEM for any purpose — including commercial use, self-hosting it for
  your own organization, or running it for your clients;
- **Study** the source code, which is public;
- **Modify** ExSIEM and adapt it to your needs;
- **Redistribute** it, including your modified versions, provided you keep them
  under the GPLv2 and make corresponding source available (the usual GPL
  "copyleft").

There are no "enterprise-only" code modules and no feature gating in the
license. The GPLv2 applies uniformly to the whole repository.

## How the project is funded

Development is funded by **optional paid offerings**, not by license
restrictions:

- **ExSIEM Cloud** — a fully managed, hosted deployment, so you don't have to run
  the infrastructure yourself.
- **The ExSIEM ULA** ([`ULA.md`](ULA.md)) — a commercial agreement for operators
  who want to run ExSIEM for third parties *without* the GPLv2's copyleft
  conditions, and who want a supported relationship with a limited warranty.

Both are offered *alongside* the open-source software. Buying either is entirely
optional and changes nothing about the license of the code: ExSIEM itself remains
GPLv2 for everyone, self-hosted, with every feature.

## The ULA is a second offer, not a restriction

`ULA.md` is a **dual-licensing** offer. The same code is available two ways:

| | GPLv2 track | ULA track |
|---|---|---|
| Cost | Free | Order Form |
| Run it for your own org | Yes | Yes |
| Run it for clients (MSSP) | **Yes** | Yes |
| Multi-tenant | **Yes** | Yes, scoped by Licensed Tenant Capacity |
| Keep your modifications private | No — copyleft applies to what you convey | **Yes** |
| Support commitment | None | Yes, at the purchased tier |
| Warranty | **None** (GPLv2 §§11–12) | Limited warranty |

Read the second column carefully, because it is the part vendors usually leave
vague: **multi-tenancy and MSSP use are already yours under the GPLv2, free.**
The ULA does not take that away and could not — GPLv2 §6 forbids imposing further
restrictions on recipients, and §0 says the act of running the Program is not
restricted. What the ULA sells is relief from *copyleft* for an operator who
wants to keep their modifications private, plus support and a warranty the GPLv2
disclaims.

### One tenant? You need none of this.

If you run a single tenant — your own organisation, at any scale — you need
nothing from the ULA. **Every feature works, with no key, no support
subscription, and no capacity to buy.** No limit on users, agents, log sources,
events per second, retention or data. Run it forever, for free, and never speak
to us. The default tenant is explicitly unrestricted in `ULA.md` §4.1, and it is
unrestricted on the GPLv2 track for the simple reason that the GPLv2 does not let
anyone restrict it.

Within the ULA, that default tenant is included and each *additional* tenant
requires Licensed Tenant Capacity (`ULA.md` §4). That is the ULA's own scope and
pricing basis. It is not a claim that a second tenant is unavailable to a GPLv2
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

**You never need a key to run ExSIEM**, under either track. Support is now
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
software under the GPLv2 and is provided without warranty, and pointing at the
ULA as an optional alternative. Accepting it is an acknowledgment of the
no-warranty disclaimer — it does not add any restriction beyond the GPLv2, and it
does not enter you into the ULA.

## Contributing, and what makes the ULA offerable

Contributions are accepted under the **GPLv2** — you keep your copyright — and
carry one additional grant: permission for Stump Industries to also license your
contribution commercially (see [`CONTRIBUTING.md`](CONTRIBUTING.md) →
*License of contributions*).

That second grant is not decoration. Dual licensing only works if the publisher
can license **every line** on both tracks. Without it, a contribution arrives
GPLv2-only, and any ULA that granted copyleft relief over it would be granting
rights in code Stump Industries does not own — the standard way dual-licensing
projects end up with an agreement that quietly promises what it cannot deliver.

It takes nothing from the commons: the GPLv2 grant stands independently and
permanently, so every contribution stays free software for everyone, including
its author, whatever happens commercially.

As at ULA 1.0 every commit in this repository was authored by Stump Industries or
an agent acting on its behalf, so there was nothing outstanding to relicense. The
grant is there to keep it that way.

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

`legal@stumpindustries.example` · <https://exsiem.example>
