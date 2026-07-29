# ExSIEM Licensing

**ExSIEM** is published by **Stump Industries, LLC**.
`Copyright (C) 2024-2026 Stump Industries, LLC`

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

Development is funded by **one optional paid service**, not by license
restrictions:

- **ExSIEM Cloud** — a fully managed, hosted deployment, so you don't have to run
  the infrastructure yourself.

That's it. It is a hosting service offered *alongside* the open-source software.
Buying it is entirely optional and changes nothing about the license of the code:
ExSIEM itself remains GPLv2 for everyone, self-hosted, with every feature.

## Support keys are optional, and are not a product tier

There is **no support subscription to buy** and **no licence to obtain** in order
to run ExSIEM. You never need a key.

ExSIEM issues exactly one kind of key: a short-lived **support access grant**. If
you ask for help and want someone to look at your install, you can activate one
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
software under the GPLv2 and is provided without warranty. Accepting it is an
acknowledgment of the no-warranty disclaimer — it does not add any restriction
beyond the GPLv2.

## Contributing

Contributions are accepted under the **GPLv2** (see [`CONTRIBUTING.md`](CONTRIBUTING.md)).

## Questions

`legal@stumpindustries.example` · <https://exsiem.example>
