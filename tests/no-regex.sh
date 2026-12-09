#!/usr/bin/env bash
# No-regex lint for proton-pass-nix.
#
# This is a lint over interpreted call sites, not a proof about all executable
# code: a fixed-string search cannot tell a regex from a glob or from prose. It
# reports the banned call sites it can see, counts the explicit exemption
# markers, and fails when
#
#   * a file outside the migration backlog contains a banned call site,
#   * a backlog file has become clean and must leave the backlog,
#   * with --release, anything at all remains: a violation, a marker, or a
#     non-empty backlog.
#
# The checker is exempt from itself: it necessarily carries the banned
# spellings as data.
set -u

root=${1:?usage: no-regex.sh ROOT [--release]}
release=0
if [ "${2:-}" = "--release" ]; then release=1; fi

self="tests/no-regex.sh"

# Files that still contain regex call sites. Each entry must keep at least one
# violation, so the backlog can only shrink, and it must be empty at release.
backlog="module.nix
bin/proton-pass-deploy
bin/proton-pass-issuance.sh
tests/deploy-wrapper.sh
tests/deployment.nix"

nix_banned="builtins.match
builtins.split
strMatching
lib.match"

shell_banned="=~
egrep
rgrep
zgrep
bzgrep
xzgrep
grep -E
grep -o
grep -P
sed -E
sed -r
awk
pgrep
--grep"

rust_banned="regex::
Regex
regex_"

violations=0
blocking=0
markers=0
backlog_hits=""
backlog_count=0

in_backlog() {
  while IFS= read -r entry; do
    [ -n "$entry" ] || continue
    [ "$entry" = "$1" ] && return 0
  done <<EOF
$backlog
EOF
  return 1
}

is_comment() {
  case "$1" in
    '#'*|'//'*|'*'*|'/*'*|'<!--'*|'--'*) return 0 ;;
  esac
  return 1
}

record() { # path, line, rule, text
  violations=$((violations + 1))
  printf 'violation %s:%s: %s\n' "$1" "$2" "$3"
  if in_backlog "$1"; then
    case "$backlog_hits" in
      *" $1 "*) : ;;
      *) backlog_hits="$backlog_hits $1 " ;;
    esac
  else
    blocking=$((blocking + 1))
  fi
}

scan_patterns() { # path, patterns
  file=$1
  while IFS= read -r pattern; do
    [ -n "$pattern" ] || continue
    while IFS= read -r hit; do
      [ -n "$hit" ] || continue
      line=${hit%%:*}
      text=${hit#*:}
      trimmed=${text#"${text%%[![:space:]]*}"}
      is_comment "$trimmed" && continue
      case "$text" in
        *no-regex-ok*) markers=$((markers + 1)); continue ;;
      esac
      record "$file" "$line" "$pattern"
    done < <(grep -Fn -- "$pattern" "$root/$file" 2>/dev/null)
  done <<EOF
$2
EOF
}

# Every grep invocation has to be a fixed-string search. Every occurrence of
# "grep " on a line is checked, not only the first one: a reference such as
# pkgs.gnugrep must neither hide a real invocation later on the same line nor
# make the line itself an invocation.
scan_grep() { # path
  file=$1
  while IFS= read -r hit; do
    [ -n "$hit" ] || continue
    line=${hit%%:*}
    text=${hit#*:}
    trimmed=${text#"${text%%[![:space:]]*}"}
    is_comment "$trimmed" && continue
    case "$text" in
      *no-regex-ok*) markers=$((markers + 1)); continue ;;
    esac
    rest=$text
    while :; do
      case "$rest" in
        *"grep "*) : ;;
        *) break ;;
      esac
      before=${rest%%"grep "*}
      after=${rest#*"grep "}
      rest=$after
      # A reference such as pkgs.gnugrep is not an invocation: skip this
      # occurrence when the character before it is part of a word, and carry
      # on with the next one.
      if [ -n "$before" ]; then
        case "${before: -1}" in
          [A-Za-z0-9_.-]) continue ;;
        esac
      fi
      case "$after" in
        *-F*) : ;;
        *) record "$file" "$line" "grep without -F"; break ;;
      esac
    done
  done < <(grep -Fn -- "grep " "$root/$file" 2>/dev/null)
}

# A dependency named regex in the crate manifest or the lock file.
scan_dependencies() { # path
  file=$1
  while IFS= read -r hit; do
    [ -n "$hit" ] || continue
    line=${hit%%:*}
    text=${hit#*:}
    case "$text" in
      *no-regex-ok*) markers=$((markers + 1)); continue ;;
    esac
    record "$file" "$line" "regex dependency"
  done < <(grep -Fn -- "regex" "$root/$file" 2>/dev/null)
}

kind_of() {
  case "$1" in
    *.nix) printf 'nix' ;;
    *.sh) printf 'shell' ;;
    *.rs) printf 'rust' ;;
    *.toml|*.lock) printf 'manifest' ;;
    *.yml|*.yaml) printf 'shell' ;;
    Dockerfile*|*/Dockerfile*) printf 'shell' ;;
    *.md) printf 'shell' ;;
    *)
      if head -c 64 "$root/$1" 2>/dev/null | grep -Fq -- "bash" ||
         head -c 64 "$root/$1" 2>/dev/null | grep -Fq -- "/sh"; then
        printf 'shell'
      else
        printf 'other'
      fi
      ;;
  esac
}

printf 'no-regex lint over %s\n' "$root"

while IFS= read -r file; do
  [ -n "$file" ] || continue
  [ "$file" = "$self" ] && continue
  kind=$(kind_of "$file")
  case "$kind" in
    nix)
      scan_patterns "$file" "$nix_banned"
      scan_patterns "$file" "$shell_banned"
      scan_grep "$file"
      ;;
    shell)
      scan_patterns "$file" "$shell_banned"
      scan_grep "$file"
      ;;
    rust)
      scan_patterns "$file" "$rust_banned"
      ;;
    manifest)
      scan_dependencies "$file"
      ;;
    *) : ;;
  esac
done < <(cd "$root" && find . -type f -not -path './.git/*' -printf '%P\n' | LC_ALL=C sort)

# The backlog is a ratchet: a file that is clean has to leave it.
while IFS= read -r entry; do
  [ -n "$entry" ] || continue
  backlog_count=$((backlog_count + 1))
  case "$backlog_hits" in
    *" $entry "*) : ;;
    *)
      printf 'stale backlog entry %s: it has no violation left, remove it\n' "$entry"
      blocking=$((blocking + 1))
      ;;
  esac
done <<EOF
$backlog
EOF

printf 'violations: %s (%s outside the backlog)\n' "$violations" "$blocking"
printf 'markers: %s\n' "$markers"
printf 'backlog entries: %s\n' "$backlog_count"

if [ "$release" = 1 ]; then
  if [ "$violations" != 0 ] || [ "$markers" != 0 ] || [ "$backlog_count" != 0 ]; then
    printf 'release check failed: the tree must have no violation, no marker and an empty backlog\n'
    exit 1
  fi
  printf 'release check passed\n'
  exit 0
fi

if [ "$blocking" != 0 ]; then
  exit 1
fi
printf 'lint passed\n'
