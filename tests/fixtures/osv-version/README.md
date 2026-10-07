# osv-version fixtures

Ground truth for `tests/osv-version.test.ts` (the gate for `server/osvVersion.ts`).
Everything here is small, committed, and readable without dpkg, rpm or apk installed.

| File | What it is |
|---|---|
| `dpkg-vectors.tsv` | 600 pairs `a<TAB>b<TAB>verdict` (-1, 0, 1 for a vs b) with the verdict `dpkg --compare-versions` gave (dpkg 1.22.6). |
| `named-vectors.json` | Cases a reader can check by eye, `[a, b, verdict, note]`, for dpkg, rpm and apk. |
| `record-*.json` | Ten real OSV advisories, trimmed (see below). |
| `expected-verdicts.json` | For every `affected` entry in those records, installed versions around each boundary and whether each is affected, with the reason. |

## dpkg-vectors.tsv

The pairs are real version strings from OSV's Debian and Ubuntu data (fixed events and `versions`
lists), two versions of the same source package, one-edit variants of real versions (`~1`, `+b1`,
an epoch, the last number plus or minus one, a leading zero, ...), the versions installed on the
machine that built the file, and short random strings over `0-9 a-z A-Z ~ . + - :`. A pair dpkg
rejects (exit status 2) has no verdict and was dropped. There is no generator in the repo on
purpose: the pair list is data, and what has to be repeatable is the verdict. This loop derives it
again from the first two columns; run it from the repository root where dpkg is installed and it
prints nothing when the file is right (it was run against the committed file: 600 pairs, 0
mismatches):

```sh
grep -v '^#' tests/fixtures/osv-version/dpkg-vectors.tsv | while IFS="$(printf '\t')" read -r a b v; do
  if dpkg --compare-versions "$a" lt "$b"; then r=-1; elif dpkg --compare-versions "$a" gt "$b"; then r=1; else r=0; fi
  [ "$r" = "$v" ] || echo "MISMATCH: $a $b committed=$v dpkg=$r"
done
```

To add pairs, append `a<TAB>b<TAB>$r` lines produced by the same `if` chain. Do not hand-edit a
verdict: the file is only worth anything while every line came from dpkg. The test does not need
dpkg; it needs this file.

## named-vectors.json

One array per scheme. Each row is `[a, b, expected sign of compare(a, b), note]`; the test checks
both directions.

* **dpkg** (40 rows): every row was run through `dpkg --compare-versions` 1.22.6, both directions.
* **rpm** (109 rows): the first 91 are the cases in rpm's `tests/rpmvercmp.at` (written down from
  memory, then run through rpm 4.18.2's own `rpmvercmp` in librpmio, called through ctypes: all 91
  agree). The rest are `epoch:version-release` cases, run through rpm 4.18.2's `rpm.ver` (Lua) and
  `rpm.labelCompare` (Python): all agree. The rpm tools came from the Ubuntu 24.04 `rpm`,
  `librpm9t64`, `librpmio9t64` and `python3-rpm` packages, unpacked into a scratch directory,
  not installed.
* **apk** (43 rows): no apk binary was available, so these are checked against published
  vectors only. The tag at the start of each note says how: `[version.data]` the pair is a line
  of apk-tools' `test/version.data`; `[go-port]` it follows from apk-tools' suffix table and the
  Go port of version.c (`github.com/knqyf263/go-apk-version`) agrees; `[deviation]` the module
  deliberately differs from that port (see the header of `server/osvVersion.ts`); `[module]`
  documented module behaviour that no reference was run against (`~hash`, and the raw-string
  fallback for two invalid versions the token machine cannot tell apart).
  All 728 comparisons of `version.data` also hold in both directions; that file is GPL-licensed
  and is not committed.

## record-*.json

Excerpts of public OSV advisories, kept to `id`, `aliases` (OSV's `aliases`, or `upstream` where a
source leaves `aliases` empty) and `affected[]` with `package.name`, `package.ecosystem`,
`ranges` and at most twelve `versions`. Sources: Debian (`DEBIAN-CVE-2007-0855`,
`DEBIAN-CVE-2023-38039`), Ubuntu (`UBUNTU-CVE-2026-55153`), Alpine (`ALPINE-CVE-2021-28706`,
`ALPINE-CVE-2018-6196`), AlmaLinux (`ALSA-2023:5455`), Rocky Linux (`RLSA-2023:5455`), Red Hat
(`RHSA-2023:5455`, `RHEA-2024:1143`), SUSE (`SUSE-EL-9-CLIENT-TOOLS-2023-4757`). A `:` in an id is
a `_` in the file name.

`ALPINE-CVE-2018-6196` is kept on purpose. Its `versions` list names `0.5.4-r0` and `0.5.5-r0`,
which are NEWER than the fixed version `0.5.3_git20241203-r0` in its own `ranges`. That is the
record contradicting itself (Alpine's converter listing versions the range correctly excludes);
the module follows `ranges`, and the test says so.

## expected-verdicts.json

Keyed `record id | ecosystem | package`. The dpkg and rpm rows were checked against the real tools
(`dpkg --compare-versions`; rpm's `rpm.ver`); the apk rows follow from the apk ordering rules.
