#!/usr/bin/env bash
# TuxHarden: read-only security audit for Linux hosts and mounted images.
set -uo pipefail

ROOT=''
FORMAT='text'
RESULTS=() # each entry: status|id|message|fix

usage() {
  cat <<'EOF'
Usage: tuxharden.sh [--root DIR] [--format text|json]

  --root DIR      Audit a mounted image instead of the running system
  --format NAME   Output format: text (default) or json
  -h, --help      Show this help

Exit codes: 0 no failures, 1 at least one failure, 2 usage error
EOF
}

report() { RESULTS+=("$1|$2|$3|${4:-}"); }

# Prints sshd_config directives, expanding Include and stopping at the first
# Match block, because settings inside one only apply to some connections.
sshd_lines() {
  local file=$1 depth=${2:-0} line key value pattern included patterns
  [[ -r $file && $depth -lt 8 ]] || return 0
  while IFS= read -r line || [[ -n $line ]]; do
    line=${line%%#*}
    line=${line//=/ }
    read -r key value <<<"$line"
    case ${key,,} in
      '') ;;
      match) return 0 ;;
      include)
        # read splits without globbing. An unquoted $value would match host files.
        read -ra patterns <<<"$value"
        for pattern in "${patterns[@]}"; do
          [[ $pattern == /* ]] || pattern="/etc/ssh/$pattern"
          for included in "$ROOT"$pattern; do
            sshd_lines "$included" $((depth + 1))
          done
        done
        ;;
      *) printf '%s %s\n' "${key,,}" "$value" ;;
    esac
  done <"$file"
}

# sshd uses the first value it finds for a keyword, not the last.
sshd_value() {
  awk -v key="$1" -v fallback="$2" \
    '$1 == key && !found { print tolower($2); found = 1 } END { if (!found) print fallback }' \
    <<<"$SSHD_CONFIG"
}

check_ssh() {
  local config="$ROOT/etc/ssh/sshd_config" value
  if [[ ! -e $config ]]; then
    report PASS SSH-00 'No SSH server configuration found'
    return
  fi
  if [[ ! -r $config ]]; then
    report UNKNOWN SSH-00 'sshd_config is not readable' 'Run as root'
    return
  fi
  SSHD_CONFIG=$(sshd_lines "$config")

  value=$(sshd_value permitrootlogin prohibit-password)
  case $value in
    no) report PASS SSH-01 'Root login over SSH is disabled' ;;
    yes) report FAIL SSH-01 'Root can log in over SSH with a password' 'PermitRootLogin no' ;;
    *) report WARN SSH-01 "Root login over SSH is limited to: $value" 'PermitRootLogin no' ;;
  esac

  value=$(sshd_value passwordauthentication yes)
  if [[ $value == no ]]; then report PASS SSH-02 'SSH password authentication is disabled'
  else report WARN SSH-02 'SSH accepts passwords' 'Use keys, then set PasswordAuthentication no'; fi

  value=$(sshd_value permitemptypasswords no)
  if [[ $value == no ]]; then report PASS SSH-03 'SSH rejects empty passwords'
  else report FAIL SSH-03 'SSH accepts empty passwords' 'PermitEmptyPasswords no'; fi

  value=$(sshd_value x11forwarding no)
  if [[ $value == no ]]; then report PASS SSH-04 'X11 forwarding is disabled'
  else report WARN SSH-04 'X11 forwarding is enabled' 'X11Forwarding no'; fi
}

check_accounts() {
  local passwd="$ROOT/etc/passwd" shadow="$ROOT/etc/shadow" names
  if [[ -r $passwd ]]; then
    names=$(awk -F: '$3 == 0 && $1 != "root" { print $1 }' "$passwd" | paste -sd, -)
    if [[ -z $names ]]; then report PASS ACC-01 'Only root has UID 0'
    else report FAIL ACC-01 "Extra accounts with UID 0: $names" 'Remove them or give them a normal UID'; fi
  else
    report UNKNOWN ACC-01 '/etc/passwd is not readable'
  fi
  if [[ -r $shadow ]]; then
    names=$(awk -F: '$1 != "" && $2 == "" { print $1 }' "$shadow" | paste -sd, -)
    if [[ -z $names ]]; then report PASS ACC-02 'No account has an empty password'
    else report FAIL ACC-02 "Accounts with an empty password: $names" 'Lock them with: passwd -l NAME'; fi
  else
    report UNKNOWN ACC-02 '/etc/shadow is not readable' 'Run as root'
  fi
}

check_sysctl() {
  local id=$1 key=$2 allowed=$3 message=$4 value
  local file="$ROOT/proc/sys/${key//.//}"
  if [[ ! -r $file ]]; then
    report UNKNOWN "$id" "$key is not available"
    return
  fi
  value=$(<"$file")
  if [[ " $allowed " == *" $value "* ]]; then report PASS "$id" "$message"
  else report FAIL "$id" "$key is $value" "sysctl -w $key=${allowed%% *}"; fi
}

file_mode() { stat -c '%a' -- "$1" 2>/dev/null; }

# Fails when the file grants any permission bit outside the allowed mask.
check_mode() {
  local id=$1 path=$2 allowed=$3 mode
  [[ -e $ROOT$path ]] || return 0
  if ! mode=$(file_mode "$ROOT$path"); then
    report UNKNOWN "$id" "Cannot read permissions of $path"
  elif (( (8#$mode & ~8#$allowed) == 0 )); then
    report PASS "$id" "$path has safe permissions ($mode)"
  else
    report FAIL "$id" "$path is too permissive ($mode)" "chmod $allowed $path"
  fi
}

run_checks() {
  check_ssh
  check_accounts
  check_sysctl KRN-01 kernel.randomize_va_space '2' 'Address space randomization is fully enabled'
  check_sysctl KRN-02 kernel.kptr_restrict '1 2' 'Kernel pointers are hidden from users'
  check_sysctl KRN-03 kernel.dmesg_restrict '1' 'Kernel log is restricted to administrators'
  check_sysctl KRN-04 fs.protected_symlinks '1' 'Symlink protection is enabled'
  check_sysctl NET-01 net.ipv4.tcp_syncookies '1 2' 'SYN cookies are enabled'
  check_sysctl NET-02 net.ipv4.conf.all.accept_redirects '0' 'ICMP redirects are ignored'
  check_sysctl NET-03 net.ipv4.conf.all.accept_source_route '0' 'Source routing is disabled'
  check_mode FIL-01 /etc/passwd 644
  check_mode FIL-02 /etc/shadow 640
  check_mode FIL-03 /etc/sudoers 440
  check_mode FIL-04 /etc/ssh/sshd_config 644
}

json_escape() {
  local text=$1
  text=${text//\\/\\\\}
  text=${text//\"/\\\"}
  printf '%s' "${text//[[:cntrl:]]/ }"
}

print_json() {
  local entry status id message fix separator=''
  printf '['
  for entry in "${RESULTS[@]}"; do
    IFS='|' read -r status id message fix <<<"$entry"
    printf '%s\n  {"id":"%s","status":"%s","message":"%s","fix":"%s"}' "$separator" "$id" "$status" \
      "$(json_escape "$message")" "$(json_escape "$fix")"
    separator=','
  done
  printf '\n]\n'
}

print_text() {
  local entry status id message fix
  for entry in "${RESULTS[@]}"; do
    IFS='|' read -r status id message fix <<<"$entry"
    printf '[%-7s] %s  %s\n' "$status" "$id" "$message"
    [[ $status == PASS || -z $fix ]] || printf '%20sFix: %s\n' '' "$fix"
  done
}

main() {
  while (($#)); do
    case $1 in
      --root)
        [[ -n ${2:-} && -d $2 ]] || { echo 'tuxharden: --root needs a directory' >&2; return 2; }
        ROOT=${2%/}
        shift 2
        ;;
      --format)
        [[ ${2:-} == text || ${2:-} == json ]] || { echo 'tuxharden: --format must be text or json' >&2; return 2; }
        FORMAT=$2
        shift 2
        ;;
      -h | --help) usage; return 0 ;;
      *) echo "tuxharden: unknown option $1" >&2; usage >&2; return 2 ;;
    esac
  done
  run_checks
  "print_$FORMAT"
  local entry
  for entry in "${RESULTS[@]}"; do [[ $entry == FAIL* ]] && return 1; done
  return 0
}

# Allow the tests to source this file without running an audit.
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then main "$@"; fi
