#!/usr/bin/env bash
# The installer must identify a supported host WITHOUT lsb_release.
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
    sed -n '/^check_ubuntu() {/,/^}/p'       "$INSTALLER"
    echo "${1:-check_ubuntu}"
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

write_os_release 'ID=ubuntu' 'VERSION_ID="25.10"' 'VERSION_CODENAME=questing'
out=$(run_check); ok $? "a newer Ubuntu (25.10) is accepted too"

echo
echo "=== unsupported hosts are still refused ==="
write_os_release 'ID=ubuntu' 'VERSION_ID="22.04"' 'VERSION_CODENAME=jammy'
out=$(run_check); rc=$?
[[ $rc -ne 0 ]]; ok $? "Ubuntu 22.04 is refused (dropped for TimescaleDB/glibc/Node mismatches)"
grep -q "Current: 22.04" <<<"$out"; ok $? "…and the message names the version actually found"

# The regression a version-only check would introduce: Fedora 41 parses to 41.
write_os_release 'ID=fedora' 'VERSION_ID=41'
out=$(run_check); rc=$?
[[ $rc -ne 0 ]]; ok $? "Fedora 41 is refused — a major >= 24 is NOT sufficient, the ID must be ubuntu"
grep -q "fedora 41" <<<"$out"; ok $? "…and the message names the distro it actually found"

write_os_release 'ID=debian' 'VERSION_ID="13"'
out=$(run_check); [[ $? -ne 0 ]]; ok $? "Debian 13 is refused"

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
grep -q '_tsdb_codename=\$(_ubuntu_codename' "$INSTALLER"; ok $? "…it resolves the codename through _ubuntu_codename first"
grep -q 'Could not determine the Ubuntu release codename' "$INSTALLER"; ok $? "…and skips the repo deliberately when nothing can name the release"

echo
echo "=== /etc/os-release is parsed, never sourced ==="
# Sourcing would execute whatever a derivative distribution put in the file.
grep -qE '^\s*(\.|source) .*(os-release|OS_RELEASE_FILE)' "$INSTALLER"; ok $((1-$?)) "install.sh never sources the os-release file"

echo
echo "$passed passed, $failed failed"
[[ $failed -eq 0 ]] || exit 1
echo "✅ the installer identifies a supported host without lsb_release."
