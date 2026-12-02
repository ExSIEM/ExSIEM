# Detection as code

Keep a tenant's detection rules in a git repository. Changes are reviewed as pull
requests. Every rule carries its own example log lines, and those are checked by
the same evaluator the engine runs before anything reaches the server.

## What you need

- A repository with your rules as **Sigma YAML** (`.yml` / `.yaml`, any folder
  layout, one or more rules per file). Rules exported from ExSIEM (**Correlation
  Rules → Export Sigma**) are already in this format.
- An **API key** with the **Manage detection rules** (`manage:rules`) scope, for the
  tenant the rules belong to (**Sign-in & Access → API keys**).
- `tools/exsiem-detections.mjs` from this repository. It is one file with no
  dependencies (Node 18 or newer); copy it into the rules repository.

## A rule file

```yaml
title: Encoded PowerShell launched by an Office application
id: 2f6a6f4e-4a3c-4c8e-9a51-6c0d1e7b9f10     # required: keeps the rule's identity across edits
status: stable
level: high
logsource: { product: windows }
detection:
  selection:
    CommandLine|contains: ' -enc '
  condition: selection
x-exsiem-tests:
  match:      # raw log lines this rule must match
    - 'host=ws01 proc=powershell.exe cmd="powershell.exe -nop -enc SQBFAFgA"'
  nomatch:    # raw log lines it must not match
    - 'host=ws01 proc=powershell.exe cmd="powershell.exe -File backup.ps1"'
```

- **`id`** is required. It is how a change to the file updates the same rule
  instead of adding a copy. Use a UUID and never reuse one.
- **`x-exsiem-tests`** lines are parsed exactly as ingest parses them, then
  evaluated by the production rule evaluator. That is the same code that decides
  what the engine matches and what the rule editor's **Test** button shows. A
  threshold or sequence rule's test says whether **one** event counts toward it.

## Plan and apply

```bash
export EXSIEM_API_KEY=...            # manage:rules
node exsiem-detections.mjs plan  --server https://siem.example.com --dir rules --source github.com/acme/detections
node exsiem-detections.mjs apply --server https://siem.example.com --dir rules --source github.com/acme/detections
```

For each rule, `plan` reports one of:

| Action | Meaning |
|---|---|
| `+` create | The tenant has no rule with this id. It is created **disabled** unless you pass `--enable-new`. |
| `~` update | The file differs from the live rule. The fields that changed are listed. |
| `=` unchanged | Identical. Nothing is written. |
| `-` retire | A rule **this repository** created that is no longer in it. It is disabled, not deleted, so its alerts keep their rule. `--no-retire` turns this off. |

`apply` does the same work and changes nothing at all if any file fails to parse,
any rule is refused, or any test line fails. Every change is recorded in the rule's
version history, with the repository as the source.

What a sync never changes is whether an **existing** rule is switched on. If the
SOC turned a noisy rule off, it stays off after the next sync.

Exit status: `0` clean, `1` a test failed, a file is wrong, or apply was refused,
`2` usage or connection problems.

## In GitHub Actions

```yaml
# .github/workflows/detections.yml in the rules repository
name: Detections
on:
  pull_request:
  push:
    branches: [main]
jobs:
  detections:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with: { node-version: 20 }
      - name: Plan (every pull request) — fails if a rule's tests fail
        if: github.event_name == 'pull_request'
        run: node tools/exsiem-detections.mjs plan --server "${{ vars.EXSIEM_URL }}" --dir rules
        env: { EXSIEM_API_KEY: "${{ secrets.EXSIEM_API_KEY }}" }
      - name: Apply (main only)
        if: github.event_name == 'push'
        run: node tools/exsiem-detections.mjs apply --server "${{ vars.EXSIEM_URL }}" --dir rules --enable-new
        env: { EXSIEM_API_KEY: "${{ secrets.EXSIEM_API_KEY }}" }
```

Inside GitHub Actions, `--source` defaults to `github.com/<owner>/<repo>`. The plan
is also written to the job summary.

If the server uses a private certificate authority, set
`NODE_EXTRA_CA_CERTS=/path/to/ca.pem`.

## The API

| Method | Path | |
|---|---|---|
| `POST` | `/api/siem/detections/plan` | `{ source, files: [{ path, yaml }], enableNew?, retire? }` → the plan, tests run. Changes nothing. |
| `POST` | `/api/siem/detections/apply` | The same body. `200` with the plan when applied, `422` with the reason when refused. |

Both need a content developer or above, or a key with `manage:rules`. Limits: 2,000
files, 5 MB per call, 100 test lines per rule.

`tests/detection-as-code.test.ts` drives both routes against a real database and the
CLI against a stand-in server.
