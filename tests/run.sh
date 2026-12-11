#!/usr/bin/env bash
# Builds fake root filesystems and checks what TuxHarden reports about them.
set -u
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=../tuxharden.sh
source "$here/../tuxharden.sh"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
failed=0

expect() { # name, actual, expected
  if [[ $2 == "$3" ]]; then echo "ok    $1"
  else echo "FAIL  $1 (got '$2', expected '$3')"; failed=$((failed + 1)); fi
}
status_of() { printf '%s\n' "${RESULTS[@]}" | awk -F'|' -v id="$1" '$2 == id { print $1; exit }'; }

ROOT="$work/fake"
mkdir -p "$ROOT"/etc/ssh/sshd_config.d "$ROOT"/proc/sys/kernel

# The first value wins, includes are expanded, and Match blocks are ignored.
cat >"$ROOT/etc/ssh/sshd_config" <<'EOF'
Include /etc/ssh/sshd_config.d/*.conf
PermitRootLogin no
PasswordAuthentication yes
X11Forwarding=yes   # comment
Match User backup
  PermitEmptyPasswords yes
EOF
echo 'PermitRootLogin yes' >"$ROOT/etc/ssh/sshd_config.d/10-cloud.conf"
echo 'PasswordAuthentication no' >>"$ROOT/etc/ssh/sshd_config.d/10-cloud.conf"
RESULTS=(); check_ssh
expect 'included file overrides later value' "$(status_of SSH-01)" FAIL
expect 'included PasswordAuthentication wins' "$(status_of SSH-02)" PASS
expect 'Match block is not global' "$(status_of SSH-03)" PASS
expect 'key=value syntax is understood' "$(status_of SSH-04)" WARN

# Include patterns must match files in the image, never files on the host.
mkdir -p "$work/conf" "$ROOT$work/conf"
echo 'PermitRootLogin no' >"$work/conf/host.conf"
echo 'PermitRootLogin yes' >"$ROOT$work/conf/image.conf"
echo "Include $work/conf/*.conf" >"$ROOT/etc/ssh/sshd_config"
RESULTS=(); check_ssh
expect 'Include reads the image, not the host' "$(status_of SSH-01)" FAIL

printf 'root:x:0:0::/root:/bin/sh\ntoor:x:0:0::/root:/bin/sh\n' >"$ROOT/etc/passwd"
printf 'root:!:1::::::\nguest::1::::::\n' >"$ROOT/etc/shadow"
RESULTS=(); check_accounts
expect 'extra UID 0 account' "$(status_of ACC-01)" FAIL
expect 'empty password' "$(status_of ACC-02)" FAIL

echo 2 >"$ROOT/proc/sys/kernel/randomize_va_space"
RESULTS=()
check_sysctl A kernel.randomize_va_space 2 ok
check_sysctl B kernel.randomize_va_space 1 ok
check_sysctl C kernel.does_not_exist 1 ok
expect 'sysctl match' "$(status_of A)" PASS
expect 'sysctl mismatch' "$(status_of B)" FAIL
expect 'missing sysctl is unknown, not a pass' "$(status_of C)" UNKNOWN

# file_mode is replaced because some filesystems ignore chmod.
RESULTS=()
file_mode() { echo 600; }; check_mode A /etc/shadow 640
file_mode() { echo 644; }; check_mode B /etc/shadow 640
file_mode() { echo 4755; }; check_mode C /etc/shadow 755
expect 'stricter mode passes' "$(status_of A)" PASS
expect 'world-readable shadow fails' "$(status_of B)" FAIL
expect 'setuid bit fails' "$(status_of C)" FAIL

expect 'JSON escaping' "$(json_escape 'a "b" \c')" 'a \"b\" \\c'
bash "$here/../tuxharden.sh" --root "$ROOT" --format json >"$work/out.json"
expect 'exit code 1 on failures' "$?" 1
bash "$here/../tuxharden.sh" --root "$work/missing" >/dev/null 2>&1
expect 'exit code 2 on bad usage' "$?" 2

echo "$failed failed"
((failed == 0))
