#!/usr/bin/env bash
# The installer must identify a supported host WITHOUT lsb_release,
# and must accept EXACTLY the Ubuntu LTS releases ExSIEM supports:
# 22.04 LTS, 24.04 LTS and 26.04 LTS — a list, never a floor.
#
# `lsb_release` is a python3 script shipped by the OPTIONAL `lsb-release`
# package. Every minimal Ubuntu image — cloud, container, debootstrap — omits
# it. install.sh used it as its ONLY source of OS identity, so a genuine
# Ubuntu 24.04 host was told "Ubuntu 24.04 LTS or newer required" and refused
# to install, offering an override named EXSIEM_ALLOW_UNSUPPORTED_OS on a
# fully supported OS. Reproduced on this Ubuntu 24.04.4 host by removing only
# lsb_release from PATH.
#
# A second, quieter instance had the same root cause: the TimescaleDB apt line
# interpolated `$(lsb_release -c -s)` directly, so on the same host it wrote
# "…/ubuntu/  main" with an empty codename, apt-get update failed, and the
# repo was rolled back — losing TimescaleDB on a host where it installs fine.
#
# The matrix below is what a version number alone cannot decide: Fedora 41 and
# Ubuntu 24.04 both parse to major >= 24, so dropping lsb_release without also
# checking ID would have started ACCEPTING Fedora. That case is pinned here.
#
# The supported set is an explicit LIST: 22.04 LTS, 24.04 LTS and 26.04 LTS.
# Not a ">= 22.04" floor — a floor silently claims support for every future
# release, including the interim ones (22.10, 23.04, 24.10, 25.04, 25.10,
# 26.10) that ship untested glibc/Node/PostgreSQL combinations and go EOL nine
# months out. 26.04 was added on purpose (Ubuntu 26.04 ships PostgreSQL 18, and
# the schema push and SQL migrations were exercised against it); 26.10 and
# 27.04 are refused until someone does the same for them. Every point release
# (22.04.x, 24.04.1 … 24.04.4, 26.04.x) reports the two-part VERSION_ID, so a
# whole LTS line matches.
#
# 22.04 was dropped once and is back on measurement. The reason recorded for
# dropping it — "TimescaleDB / glibc / Node mismatches" — was checked against a
# real jammy image: NodeSource serves the release-agnostic `nodistro` channel,
# glibc 2.35 clears Node 22's 2.28 floor, every package install.sh needs is in
# the jammy archive, and nginx 1.18 accepts the `listen 443 ssl http2` form the
# installer writes. The real difference is PostgreSQL 14 rather than 16, so the
# schema push, the 44 SQL migrations and a server boot were run against a live
# PostgreSQL 14.24 first: 150 tables, 44 ledgered migrations, an idempotent
# re-run, /api/health returning healthy and no SQL error in the boot log.
#
# Run:  bash tests/installer-os-detection.test.sh
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALLER="$ROOT/install.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

passed=0; failed=0
ok()   { if [[ $1 == 0 ]]; then passed=$((passed+1)); echo "  ✓ $2"; else failed=$((failed+1)); echo "  ✗ FAIL: $2"; fi }

# A PATH with a working shell and coreutils but deliberately NO lsb_release —
# this is the minimal-image condition, reproduced without a container.
NOLSB="$TMP/nolsb"; mkdir -p "$NOLSB"
for c in bash sh grep sed cut tr cat echo env printf uname; do
  p="$(command -v "$c" 2>/dev/null)" && ln -sf "$p" "$NOLSB/$c"
done

refused() { [[ $1 -ne 0 ]]; }   # the check exited non-zero
write_os_release() { printf '%s\n' "$@" > "$TMP/os-release"; }

# Drive the REAL functions out of install.sh rather than a copy of the logic:
# a copy would keep passing after install.sh changed underneath it.
run_check() {
  local harness="$TMP/harness.sh"
  {
    echo 'print_error(){ echo "ERROR: $*"; }'
    echo 'print_warning(){ echo "WARN: $*"; }'
    echo 'print_success(){ echo "OK: $*"; }'
    sed -n '/^_os_release_field() {/,/^}/p'  "$INSTALLER"
    sed -n '/^_ubuntu_codename() {/,/^}/p'   "$INSTALLER"
    grep -m1 '^is_rhel() {' "$INSTALLER"
    sed -n '/^_os_family_of() {/,/^}/p'      "$INSTALLER"
    sed -n '/^_apply_os_layout() {/,/^}/p'   "$INSTALLER"
    sed -n '/^check_os() {/,/^}/p'           "$INSTALLER"
    echo "${1:-check_os}"
    # What the check decided, for the cases that assert on it.
    # shellcheck disable=SC2016  # written into the harness to expand THERE, not here
    [[ -n "${1:-}" ]] || echo 'echo "FAMILY=$OS_FAMILY MAJOR=$OS_MAJOR NGINX_ENABLED=$NGINX_ENABLED LINK=$NGINX_SITE_LINK CRON=$CRON_SERVICE"'
  } > "$harness"
  ( export PATH="$NOLSB" EXSIEM_OS_RELEASE_FILE="$TMP/os-release"
    bash "$harness" 2>&1 ) ; return $?
}

echo "=== the functions were actually extracted (guarding the guard) ==="
write_os_release 'ID=ubuntu' 'VERSION_ID="24.04"' 'VERSION_CODENAME=noble'
out=$(run_check); rc=$?
[[ -n "$out" ]]; ok $? "the harness produced output — an empty extraction would make every check below vacuous"

echo
echo "=== a supported host with NO lsb_release installs (the reported blocker) ==="
ok $rc "Ubuntu 24.04 with lsb_release absent is ACCEPTED"
grep -q "OK: Ubuntu 24.04" <<<"$out"; ok $? "…and is reported as Ubuntu 24.04, read from /etc/os-release"
grep -qi "EXSIEM_ALLOW_UNSUPPORTED_OS" <<<"$out"; ok $((1-$?)) "…without telling the operator to override an 'unsupported OS' on a supported one"

write_os_release 'ID=ubuntu' 'VERSION_ID="24.04"' 'VERSION_CODENAME=noble'
out=$(run_check); grep -q "OK: Ubuntu 24.04 LTS" <<<"$out"; ok $? "…and is named as the LTS it is"

echo
echo "=== Ubuntu 22.04 LTS is a supported release (re-added on measurement) ==="
# The exact /etc/os-release the ubuntu:22.04 image ships.
write_os_release 'PRETTY_NAME="Ubuntu 22.04.5 LTS"' 'NAME="Ubuntu"' 'VERSION_ID="22.04"' \
  'VERSION="22.04.5 LTS (Jammy Jellyfish)"' 'VERSION_CODENAME=jammy' 'ID=ubuntu' 'ID_LIKE=debian' \
  'UBUNTU_CODENAME=jammy'
out=$(run_check); rc=$?
ok $rc "Ubuntu 22.04 with lsb_release absent is ACCEPTED"
grep -q "OK: Ubuntu 22.04 LTS" <<<"$out"; ok $? "…and is named as the LTS it is"
grep -qi "EXSIEM_ALLOW_UNSUPPORTED_OS" <<<"$out"; ok $((1-$?)) "…without telling the operator to override an 'unsupported OS' on a supported one"

echo
echo "=== Ubuntu 26.04 LTS is a supported release (opted in deliberately) ==="
# The exact /etc/os-release an Ubuntu 26.04 (Resolute Raccoon) image ships —
# every field, in the order the image writes them — so this pins the real
# file shape and not a two-line sketch of it.
write_os_release 'PRETTY_NAME="Ubuntu 26.04 LTS"' 'NAME="Ubuntu"' 'VERSION_ID="26.04"' \
  'VERSION="26.04 (Resolute Raccoon)"' 'VERSION_CODENAME=resolute' 'ID=ubuntu' 'ID_LIKE=debian' \
  'HOME_URL="https://www.ubuntu.com/"' 'UBUNTU_CODENAME=resolute'
out=$(run_check); rc=$?
ok $rc "Ubuntu 26.04 with lsb_release absent is ACCEPTED"
grep -q "OK: Ubuntu 26.04 LTS" <<<"$out"; ok $? "…and is named as the LTS it is"
grep -qi "EXSIEM_ALLOW_UNSUPPORTED_OS" <<<"$out"; ok $((1-$?)) "…without telling the operator to override an 'unsupported OS' on a supported one"
out=$(run_check _ubuntu_codename); grep -qx "resolute" <<<"$out"; ok $? "…and the codename resolves to resolute for the apt lines that key off it"

echo
echo "=== every OTHER Ubuntu is refused — the supported set is a list, not a floor ==="
# A ">= 24.04" floor would accept all of these without anyone testing them.
# Supporting a release is a decision, not a side effect of its number.
for v in 24.10 25.04 25.10; do
  write_os_release 'ID=ubuntu' "VERSION_ID=\"$v\""
  out=$(run_check); rc=$?
  [[ $rc -ne 0 ]]; ok $? "Ubuntu $v is refused (interim release, never tested, EOL in 9 months)"
done
write_os_release 'ID=ubuntu' 'VERSION_ID="26.10"'
out=$(run_check); [[ $? -ne 0 ]]; ok $? "Ubuntu 26.10 is refused — accepting 26.04 did not become a '>= 26.04' floor"
# …and accepting 22.04 did not become a floor DOWNWARD, or sideways onto the
# interim releases that sit between it and 24.04.
write_os_release 'ID=ubuntu' 'VERSION_ID="20.04"' 'VERSION_CODENAME=focal'
out=$(run_check); [[ $? -ne 0 ]]; ok $? "Ubuntu 20.04 is refused — re-adding 22.04 did not open the door to every older LTS"
for v in 22.10 23.04 23.10; do
  write_os_release 'ID=ubuntu' "VERSION_ID=\"$v\""
  out=$(run_check); [[ $? -ne 0 ]]; ok $? "Ubuntu $v is refused (interim release between 22.04 and 24.04, never tested, EOL)"
done
write_os_release 'ID=ubuntu' 'VERSION_ID="27.04"'
out=$(run_check); rc=$?
[[ $rc -ne 0 ]]; ok $? "Ubuntu 27.04 is refused — the next release after 26.04 is opted in deliberately, not by arithmetic"
grep -q "22.04 LTS, 24.04 LTS or 26.04 LTS" <<<"$out"; ok $? "…and the refusal names ALL THREE supported releases, so the operator knows what to provision"
grep -q "27.04" <<<"$out"; ok $? "…and names the version actually found"

# Point releases are the SAME release and must keep working.
for v in 24.04.1 24.04.4; do
  write_os_release 'ID=ubuntu' "VERSION_ID=\"24.04\"" 'VERSION_CODENAME=noble'
  out=$(run_check); ok $? "the 24.04 point release line (e.g. $v, VERSION_ID 24.04) is accepted"
done
write_os_release 'ID=ubuntu' 'VERSION_ID="26.04"' 'VERSION_CODENAME=resolute'
out=$(run_check); ok $? "the 26.04 point release line (e.g. 26.04.1, VERSION_ID 26.04) is accepted"
write_os_release 'ID=ubuntu' 'VERSION_ID="22.04"' 'VERSION_CODENAME=jammy'
out=$(run_check); ok $? "the 22.04 point release line (e.g. 22.04.5, VERSION_ID 22.04) is accepted"

echo
echo "=== unsupported hosts are still refused ==="
# The regression a version-only check would introduce: Fedora 41 parses to 41.
write_os_release 'ID=fedora' 'VERSION_ID=41'
out=$(run_check); rc=$?
[[ $rc -ne 0 ]]; ok $? "Fedora 41 is refused — a major >= 24 is NOT sufficient, the ID must be ubuntu"
grep -q "fedora 41" <<<"$out"; ok $? "…and the message names the distro it actually found"

write_os_release 'ID=debian' 'VERSION_ID="13"'
out=$(run_check); [[ $? -ne 0 ]]; ok $? "Debian 13 is refused"

# Derivatives that copy Ubuntu's VERSION_ID but not its ID: same rule as Fedora.
write_os_release 'ID=linuxmint' 'VERSION_ID="26.04"'
out=$(run_check); [[ $? -ne 0 ]]; ok $? "a non-Ubuntu ID reporting VERSION_ID 26.04 is refused"

echo
echo "=== Red Hat Enterprise Linux 9 and 10, Rocky Linux and AlmaLinux are supported ==="
# The os-release files these images ship (the fields the check reads).
write_os_release 'NAME="Red Hat Enterprise Linux"' 'VERSION="9.6 (Plow)"' 'ID="rhel"' 'ID_LIKE="fedora"' 'VERSION_ID="9.6"' 'PLATFORM_ID="platform:el9"'
out=$(run_check); rc=$?
ok $rc "Red Hat Enterprise Linux 9.6 is ACCEPTED"
grep -q "OK: Red Hat Enterprise Linux 9.6" <<<"$out"; ok $? "…and named with the point release the host reports"
grep -q "FAMILY=rhel MAJOR=9 " <<<"$out"; ok $? "…as the rhel family, release line 9 — the point release is not what is matched"
grep -q "NGINX_ENABLED=/etc/nginx/conf.d LINK=exsiem.conf CRON=crond" <<<"$out"; ok $? "…with nginx's conf.d, a .conf link name and the crond service selected"
write_os_release 'NAME="Red Hat Enterprise Linux"' 'VERSION="10.0 (Coughlan)"' 'ID="rhel"' 'ID_LIKE="fedora"' 'VERSION_ID="10.0"'
out=$(run_check); ok $? "Red Hat Enterprise Linux 10.0 is ACCEPTED"
write_os_release 'NAME="Rocky Linux"' 'VERSION="9.6 (Blue Onyx)"' 'ID="rocky"' 'ID_LIKE="rhel centos fedora"' 'VERSION_ID="9.6"'
out=$(run_check); rc=$?; ok $rc "Rocky Linux 9.6 is ACCEPTED"
grep -q "OK: Rocky Linux 9.6" <<<"$out"; ok $? "…and named as Rocky Linux, not as Red Hat's product"
write_os_release 'NAME="Rocky Linux"' 'ID="rocky"' 'ID_LIKE="rhel centos fedora"' 'VERSION_ID="10.0"'
out=$(run_check); ok $? "Rocky Linux 10.0 is ACCEPTED"
write_os_release 'NAME="AlmaLinux"' 'VERSION="9.6 (Sage Margay)"' 'ID="almalinux"' 'ID_LIKE="rhel centos fedora"' 'VERSION_ID="9.6"'
out=$(run_check); rc=$?; ok $rc "AlmaLinux 9.6 is ACCEPTED"
grep -q "OK: AlmaLinux 9.6" <<<"$out"; ok $? "…and named as AlmaLinux"
write_os_release 'NAME="AlmaLinux"' 'ID="almalinux"' 'ID_LIKE="rhel centos fedora"' 'VERSION_ID="10.0"'
out=$(run_check); ok $? "AlmaLinux 10.0 is ACCEPTED"

# An Ubuntu host must not pick up any of the RHEL layout.
write_os_release 'ID=ubuntu' 'ID_LIKE=debian' 'VERSION_ID="24.04"' 'VERSION_CODENAME=noble'
out=$(run_check)
grep -q "FAMILY=debian .*NGINX_ENABLED= LINK= CRON=$" <<<"$out"; ok $? "an Ubuntu host stays the debian family and no RHEL path is applied"

echo
echo "=== the RHEL list is a list too — other releases and relatives are refused ==="
write_os_release 'ID="rhel"' 'ID_LIKE="fedora"' 'VERSION_ID="8.10"'
out=$(run_check); rc=$?
refused $rc; ok $? "Red Hat Enterprise Linux 8.10 is refused (never exercised; ships Node 10 and PostgreSQL 10 by default)"
grep -q "Red Hat Enterprise Linux 8.10" <<<"$out"; ok $? "…and the refusal names what was found"
grep -q "Rocky Linux / AlmaLinux 9 or 10" <<<"$out"; ok $? "…and names the RHEL-family releases that ARE supported"
write_os_release 'ID="rhel"' 'ID_LIKE="fedora"' 'VERSION_ID="11.0"'
out=$(run_check); refused $?; ok $? "Red Hat Enterprise Linux 11 is refused — 10 did not become a floor"
write_os_release 'ID="rocky"' 'ID_LIKE="rhel centos fedora"' 'VERSION_ID="8.9"'
out=$(run_check); refused $?; ok $? "Rocky Linux 8.9 is refused"
write_os_release 'ID="centos"' 'ID_LIKE="rhel fedora"' 'VERSION_ID="9"'
out=$(run_check); refused $?; ok $? "CentOS Stream 9 is refused — major 9 is not enough, the ID must be one this is exercised on"
write_os_release 'ID="ol"' 'ID_LIKE="fedora"' 'VERSION_ID="9.5"'
out=$(run_check); refused $?; ok $? "Oracle Linux 9.5 is refused"
write_os_release 'ID="amzn"' 'ID_LIKE="fedora"' 'VERSION_ID="2023"'
out=$(run_check); refused $?; ok $? "Amazon Linux 2023 is refused"
# The override still has to know which package manager it is on.
write_os_release 'ID="centos"' 'ID_LIKE="rhel fedora"' 'VERSION_ID="9"'
out=$(EXSIEM_ALLOW_UNSUPPORTED_OS=1 run_check); rc=$?
[[ $rc -eq 0 ]] && grep -q "FAMILY=rhel" <<<"$out"; ok $? "EXSIEM_ALLOW_UNSUPPORTED_OS=1 on a RHEL relative proceeds as the rhel family, not as an apt host"

echo
echo "=== when nothing can name the OS, the error says THAT ==="
rm -f "$TMP/os-release"
out=$(run_check); rc=$?
[[ $rc -ne 0 ]]; ok $? "no /etc/os-release and no lsb_release still refuses"
grep -q "Could not identify this operating system" <<<"$out"; ok $? "…and says the OS could not be identified, instead of blaming the Ubuntu version"

echo
echo "=== the escape hatch still works ==="
out=$(EXSIEM_ALLOW_UNSUPPORTED_OS=1 run_check); rc=$?
[[ $rc -eq 0 ]]; ok $? "EXSIEM_ALLOW_UNSUPPORTED_OS=1 still bypasses the check"

echo
echo "=== the codename resolves without lsb_release (the TimescaleDB apt line) ==="
write_os_release 'ID=ubuntu' 'VERSION_ID="24.04"' 'VERSION_CODENAME=noble'
out=$(run_check _ubuntu_codename); ok $? "_ubuntu_codename succeeds with lsb_release absent"
grep -qx "noble" <<<"$out"; ok $? "…and returns the real codename, not the empty string that made the apt line malformed"

echo
echo "=== install.sh never interpolates a bare lsb_release into an apt line ==="
grep -q 'ubuntu/ \$(lsb_release' "$INSTALLER"; ok $((1-$?)) "the TimescaleDB deb line does not call lsb_release inline"
grep -q '^    codename=\$(_ubuntu_codename' "$INSTALLER"; ok $? "…it resolves the codename through _ubuntu_codename first"
grep -q 'Could not determine the Ubuntu release codename' "$INSTALLER"; ok $? "…and skips the repo deliberately when nothing can name the release"

echo
echo "=== /etc/os-release is parsed, never sourced ==="
# Sourcing would execute whatever a derivative distribution put in the file.
grep -qE '^\s*(\.|source) .*(os-release|OS_RELEASE_FILE)' "$INSTALLER"; ok $((1-$?)) "install.sh never sources the os-release file"

echo
echo "=== the install docs match the installer's supported set ==="
# Two ways the docs have drifted from check_os, both pinned:
#
#  1. A FLOOR the installer will not honour. The docs promised "Ubuntu 24.04
#     LTS (or newer)" in nine places while the installer accepted exactly 24.04
#     — a support claim the product refuses at its first check. One instance
#     survived the first version of this gate because the phrase was broken
#     across a line ("24.04 LTS or\n> newer"), so lines are joined first now.
#
#  2. A SINGLE-RELEASE claim after a second release was opted in. "The only
#     release the installer accepts" was true for 2.1127.0 through the 26.04
#     opt-in and then quietly false in every document that said it.
#
# Quoted occurrences are legitimate: historical error messages and deliberate
# contrasts ("...rather than accepting \"24.04 or newer\""). So strip every
# double-quoted span first; whatever still matches is an unquoted promise.
# The README release banner and the per-release notes under it are written by
# tools/release-notes.mjs and record history, so they are excluded too.
INSTALL_DOCS=(README.md CONTRIBUTING.md docs/DEPLOYMENT.md docs/UBUNTU_DEPLOYMENT.md
              docs/UBUNTU_24_COMPATIBILITY.md docs/DESIGN-PARTNERS.md docs/README.md
              docs/COMPLETE_ENABLEMENT_GUIDE.md GETTING_STARTED.md DEPLOYMENT.md)
doc_prose() {  # $1 = file → unquoted, banner-free prose on ONE line
  # Blockquote markers and emphasis are stripped too: the instance that slipped
  # past the first gate read "**Ubuntu 24.04 LTS or\n> newer**", and joining the
  # lines alone still left "> " between "or" and "newer".
  grep -v 'Latest (' "$ROOT/$1" \
    | grep -vE '^> \*\*[0-9]+\.[0-9]+\.[0-9]+' \
    | sed 's/"[^"]*"//g; s/^> *//; s/[*`]//g' \
    | tr '\n' ' '
}
drift=""
for f in "${INSTALL_DOCS[@]}"; do
  [[ -f "$ROOT/$f" ]] || continue
  n=$(doc_prose "$f" | grep -oE '2[46]\.04( LTS)?( +\((or|and) newer\)| +(or|and) newer)|2[46]\.04\+' | wc -l)
  [[ "$n" == "0" ]] || drift="$drift $f($n)"
done
[[ -z "$drift" ]]; ok $? "no install document promises 24.04/26.04-or-newer outside a quotation${drift:+ — drift in:$drift}"

drift=""
for f in "${INSTALL_DOCS[@]}"; do
  [[ -f "$ROOT/$f" ]] || continue
  n=$(doc_prose "$f" | grep -oiE 'the only (supported )?release\b|only (supported )?release the installer|24\.04 LTS only|only 24\.04( LTS)?\b|exactly 24\.04|24\.04 LTS exactly|Ubuntu 2[02]\.04\+|Ubuntu 20\.04\+' | wc -l)
  [[ "$n" == "0" ]] || drift="$drift $f($n)"
done
[[ -z "$drift" ]]; ok $? "no install document still claims 24.04 is the ONLY release, or advertises 20.04+/22.04+${drift:+ — drift in:$drift}"

# The supported set itself must reach the front door and the install paths.
for f in README.md GETTING_STARTED.md DEPLOYMENT.md docs/UBUNTU_24_COMPATIBILITY.md; do
  doc_prose "$f" | grep -qE '26\.04'; ok $? "$f names Ubuntu 26.04 as a supported release"
done
# 22.04 is the release this repo spent years telling people NOT to use, so the
# install docs have to say it is supported — in their own words, not only in a
# release note quoting the old position.
for f in README.md GETTING_STARTED.md DEPLOYMENT.md docs/UBUNTU_24_COMPATIBILITY.md; do
  doc_prose "$f" | grep -qE '22\.04'; ok $? "$f names Ubuntu 22.04 as a supported release"
done
# Naming it is not enough — the old position has to be GONE. These documents
# spent years saying 22.04 was refused, in those words, and a doc that still
# says so while check_os accepts it sends an operator to the wrong host
# just as surely as the reverse did.
drift=""
for f in "${INSTALL_DOCS[@]}"; do
  [[ -f "$ROOT/$f" ]] || continue
  n=$(doc_prose "$f" | grep -oiE '22\.04( LTS)? (is|are|was|were) (not supported|rejected|refused)|(not supported|rejected|refused)[^.]{0,40}22\.04( LTS)? (and|or) earlier|22\.04 and earlier[^.]{0,30}(rejected|refused|not supported)|drop(ped)? 22\.04' | wc -l)
  [[ "$n" == "0" ]] || drift="$drift $f($n)"
done
[[ -z "$drift" ]]; ok $? "no install document still says 22.04 is refused${drift:+ — drift in:$drift}"

echo
echo "$passed passed, $failed failed"
[[ $failed -eq 0 ]] || exit 1
echo "✅ the installer identifies a supported host without lsb_release and accepts exactly the supported LTS releases."
