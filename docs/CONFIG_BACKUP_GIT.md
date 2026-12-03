# Configuration backup to Git

**Backup & Recovery → Configuration backup to Git.** ExSIEM commits a tenant's configuration — detection
rules, playbooks, parsers, saved searches, reference sets, integrations and settings — to a Git repository
you choose, on demand or on a schedule. One JSON file per object, so `git log -p` on a file is the history
of that rule or playbook: what changed, when, and what it said before.

It is a second backup, not a replacement for the first. The database backup on the same page holds events,
cases, alerts and users; this one holds what your team *wrote*, in a form you can read and diff.

## Setting it up

1. Create an **empty private repository** on any Git server reachable over HTTPS.
2. Create an **access token that can write to that one repository** and nothing else (a fine-grained or
   project-scoped token; a deploy token with write access also works).
3. In ExSIEM, as a tenant administrator, open **Backup & Recovery** and fill in the card:

| Field | What it is |
|---|---|
| Repository URL | `https://…` only. The token is sent to this host, so plain `http://`, `ssh://` and local paths are refused. |
| Branch | Created by the first backup if it does not exist. History is never rewritten — there is no force push. |
| Folder in the repository | Everything inside it is replaced on each backup; everything outside it is left alone. Give each tenant its own folder (`exsiem-config/acme`) if several share a repository. |
| Username | Most servers accept any name alongside a token. |
| Access token | Stored encrypted with `FIELD_ENCRYPTION_KEY` and bound to this tenant's row (a copy placed in another tenant's row does not decrypt), never shown again, never written to the repository. Leave the field empty on a later save to keep the stored one. |
| Schedule | Manual, hourly, daily or weekly. A run with nothing changed makes no commit. |

4. **Test connection** asks the repository for the branch with your credentials and writes nothing.
   It proves the URL, the token and the network path for *reading*; write access is proven by the first backup.
5. **What would be backed up?** reads the configuration and shows the object count per kind and how many
   secret values would be left out — again without writing.
6. **Back up now.** The result names the commit that was pushed.

A Git server on a private address (the usual case on-premises) needs
`EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS=true`, the same switch a private webhook needs — see
[CONFIGURATION.md](CONFIGURATION.md). Cloud metadata addresses are refused regardless.

`git` must be installed on the server. `install.sh` and both container images install it; a from-source
install needs `apt-get install git` (the card says so if it is missing).

## What is in the repository

```
exsiem-config/
  README.md                         what this folder is
  manifest.json                     tenant, ExSIEM version, object count per kind, kinds that are incomplete
  tenant.json                       the tenant's own thresholds and options
  detection/correlation-rules/      one file per rule: <name>--<id>.json
  detection/suppression-rules/
  detection/endpoint-agent-rules/
  ingest/custom-parsers/
  reference-sets/                   each set with its entries
  response/soar-playbooks/          each playbook with its steps, in order
  notifications/channels/
  integrations/…
  search/saved-searches/
  reporting/…
  settings/…
  ai/…
  agents/…
```

The full list of kinds is the `CONFIG_SETS` table in `server/lib/configSnapshot.ts`; the card's preview
lists the ones your tenant has.

The `<id>` part is the object's id with anything but letters, digits, `_` and `-` turned into `-`. When
two objects of one kind would get the same file that way (`CORP\jdoe` and `CORP/jdoe`, `john.doe` and
`john-doe`), each one whose id was changed gets a short hash of its real id appended
(`…--user_CORP-jdoe-307105da90.json`), so neither overwrites the other. An id that was already safe keeps
its plain name.

**Left out on purpose**

- **Secrets.** Any value under a secret-named key (password, token, API key, credential, …), any stored
  ciphertext, any private key, any URL that carries a credential, and chat webhook URLs that *are* the
  credential are replaced by `<redacted: secrets are not written to Git>`. The match is by name and by
  shape: **a secret typed into a free-text field such as a description is not recognisable and would be
  written.** Use a private repository, and do not paste credentials into descriptions.
- **Counters and "last run" fields** — hit counts, last-triggered times, health. A commit means somebody
  changed something, not that a rule fired.
- **Users, API keys, enrolment tokens, sessions** and all event and case data. Those belong to the
  database backup.
- **Single sign-on (identity provider) settings.** They are credential-heavy and are not exported yet;
  they are in the database backup.

## What it does not do

- **It does not restore.** There is no "restore from Git" button. To bring one object back, read its file
  and re-create or edit the object in ExSIEM; to bring everything back, restore the database backup. An
  integration re-created from its file needs its secret entered again.
- **It is not a place to edit.** Files are rewritten on every backup; a change made in the repository is
  overwritten by the next one.
- **A very large kind is cut off, and says so.** More than 20,000 objects of one kind (or 200,000 entries
  across a tenant's reference sets) are written partially; the kind is listed under `incomplete` in
  `manifest.json`, in the commit message and in the run history.

## How it behaves

- Two runs of the same tenant never overlap; a second request while one is running is refused, and a run
  that died with its node is taken over after 20 minutes.
- A failed run is recorded as failed with git's own message, and the next scheduled run tries again.
- If someone else pushed to the branch between ExSIEM's fetch and its push, the commit is rebuilt on the
  new tip once. It is never forced.
- The remote repository's content is never checked out on the ExSIEM server; only the backup folder is
  written, from ExSIEM's side.
- Saving, removing and running are written to the audit trail. Removing the repository in ExSIEM deletes
  the settings and the stored token; it changes nothing in the repository.
- Deleting a tenant deletes its repository settings and token with it.

## API

All routes are administrator-only and tenant-scoped. See
[API_QUICK_REFERENCE.md](API_QUICK_REFERENCE.md#backup--export).

```
GET    /api/config-backup/git           settings (never the token) + environment (git version, kinds, schedules)
PUT    /api/config-backup/git           save { remoteUrl, branch, pathPrefix, authUsername, authToken, schedule, isEnabled }
DELETE /api/config-backup/git           remove the settings, the token and the run history
POST   /api/config-backup/git/test      check reachability and credentials; writes nothing
GET    /api/config-backup/git/preview   object counts, redaction count, incomplete kinds; writes nothing
POST   /api/config-backup/git/run       back up now — 200 pushed/unchanged, 422 failed, 409 already running, 404 not configured
GET    /api/config-backup/git/runs      run history
```
