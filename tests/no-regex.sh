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
# A line is skipped only when it is a comment in the language of the file it
# belongs to, never because it starts with a spelling that opens a comment in
# some other language: in this tree "--" and "*" open no comment at all, "//"
# is an attribute-set merge in Nix and a path in shell, and "/*" is a
# dereference in Rust. The manifest rule has no comment skip: a line of a crate
# manifest or of the lock file is always read as content.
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

# Short option letters that select a regular-expression engine, or a mode only
# a regex search can serve. They are read out of the leading option tokens of
# an invocation, so a combined cluster such as -qE counts as well as the
# space-separated form the fixed-string patterns above look for.
grep_banned_short="E o P"
sed_banned_short="E r"

# The long spellings of the same options.
banned_long="--extended-regexp --perl-regexp --only-matching --regexp-extended"

# Options that consume the next token. The value is never read as an option, so
# a pattern that happens to spell -F or -E can neither vouch for nor condemn
# the invocation that carries it.
short_with_value="e f m A B C D d"
long_with_value="--regexp --file --max-count --after-context --before-context --context --devices --directories --binary-files --label --group-separator --exclude --include --exclude-from --include-from --expression"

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

in_list() { # needle, space separated list
  case " $2 " in
    *" $1 "*) return 0 ;;
  esac
  return 1
}

# A whole-line block comment: the line opens with the block opener and nothing
# but blanks follows the closing delimiter, so code after it is still read.
is_block_comment() { # text, leading blanks already removed
  case "$1" in
    '/*'*) : ;;
    *) return 1 ;;
  esac
  body=${1#'/*'}
  case "$body" in
    *'*/'*) : ;;
    *) return 1 ;;
  esac
  case "${body##*'*/'}" in
    *[![:space:]]*) return 1 ;;
  esac
  return 0
}

# The comment rule is per file kind. Shell comments open with "#" and nothing
# else; Nix and Rust add a whole-line block comment; the manifest rule and the
# unclassified files have no comment skip at all.
is_comment() { # kind, text with leading blanks already removed
  case "$1" in
    shell)
      case "$2" in
        '#'*) return 0 ;;
      esac
      return 1
      ;;
    nix)
      case "$2" in
        '#'*) return 0 ;;
      esac
      is_block_comment "$2"
      return
      ;;
    rust)
      case "$2" in
        '//'*) return 0 ;;
      esac
      is_block_comment "$2"
      return
      ;;
    *)
      return 1
      ;;
  esac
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

scan_patterns() { # path, kind, patterns
  file=$1
  kind=$2
  while IFS= read -r pattern; do
    [ -n "$pattern" ] || continue
    while IFS= read -r hit; do
      [ -n "$hit" ] || continue
      line=${hit%%:*}
      text=${hit#*:}
      trimmed=${text#"${text%%[![:space:]]*}"}
      is_comment "$kind" "$trimmed" && continue
      case "$text" in
        *no-regex-ok*) markers=$((markers + 1)); continue ;;
      esac
      record "$file" "$line" "$pattern"
    done < <(grep -Fn -- "$pattern" "$root/$file" 2>/dev/null)
  done <<EOF
$3
EOF
}

# One invocation of the search tool or of the stream editor. The remainder of
# the line is cut at the earliest command or comment separator first, so a -F
# that belongs to another command, to a trailing comment or to the pattern
# itself cannot vouch for this invocation. What is left has to carry -F or
# --fixed-strings among its leading option tokens, and no banned option.
check_invocation() { # path, line, tool, text after the tool name
  remainder=$4

  for sep in '|' ';' '&' ')' '`' '#'; do
    case "$remainder" in
      *"$sep"*) remainder=${remainder%%"$sep"*} ;;
    esac
  done

  if [ "$3" = grep ]; then
    banned=$grep_banned_short
    need_fixed=1
  else
    banned=$sed_banned_short
    need_fixed=0
  fi

  fixed=0
  bad=""
  old_ifs=$IFS
  IFS=$' \t'
  read -r -a tokens <<< "$remainder"
  IFS=$old_ifs

  i=0
  while [ "$i" -lt "${#tokens[@]}" ]; do
    token=${tokens[i]}
    i=$((i + 1))
    case "$token" in
      --) break ;;
      --*)
        name=${token%%=*}
        if in_list "$name" "$banned_long"; then bad="$bad $name"; fi
        if [ "$name" = "--fixed-strings" ]; then fixed=1; fi
        if in_list "$name" "$long_with_value"; then
          case "$token" in
            *=*) : ;;
            *) i=$((i + 1)) ;;
          esac
        fi
        ;;
      -?*)
        cluster=${token#-}
        while [ -n "$cluster" ]; do
          c=${cluster%"${cluster#?}"}
          cluster=${cluster#?}
          if in_list "$c" "$short_with_value"; then
            # The rest of the cluster, or else the next token, is the value.
            [ -n "$cluster" ] || i=$((i + 1))
            break
          fi
          if in_list "$c" "$banned"; then bad="$bad $c"; fi
          if [ "$c" = F ]; then fixed=1; fi
        done
        ;;
      *)
        break ;;
    esac
  done

  if [ -n "$bad" ]; then
    record "$1" "$2" "$3 with a banned option (${bad# })"
    return
  fi
  if [ "$need_fixed" = 1 ] && [ "$fixed" = 0 ]; then
    record "$1" "$2" "grep without -F"
  fi
}

# Every occurrence of the tool name on a line is checked, not only the first
# one: a reference such as pkgs.gnugrep must neither hide a real invocation
# later on the same line nor make the line itself an invocation.
scan_tool() { # path, kind, tool
  file=$1
  kind=$2
  tool=$3
  while IFS= read -r hit; do
    [ -n "$hit" ] || continue
    line=${hit%%:*}
    text=${hit#*:}
    trimmed=${text#"${text%%[![:space:]]*}"}
    is_comment "$kind" "$trimmed" && continue
    case "$text" in
      *no-regex-ok*) markers=$((markers + 1)); continue ;;
    esac
    rest=$text
    while :; do
      case "$rest" in
        *"$tool"*) : ;;
        *) break ;;
      esac
      before=${rest%%"$tool"*}
      after=${rest#*"$tool"}
      rest=$after
      # A reference such as pkgs.gnugrep is not an invocation: skip this
      # occurrence when the character before it is part of a word, and carry
      # on with the next one.
      if [ -n "$before" ]; then
        case "${before: -1}" in
          [A-Za-z0-9_.-]) continue ;;
        esac
      fi
      # The name has to be followed by a blank, or by a closing quote and then
      # a blank: "grep" -E x and a tab after the name are invocations too.
      args=$after
      case "$args" in
        '"'*|"'"*) args=${args#?} ;;
      esac
      case "$args" in
        ' '*|$'\t'*) : ;;
        *) continue ;;
      esac
      check_invocation "$file" "$line" "$tool" "$args"
    done
  done < <(grep -Fn -- "$tool" "$root/$file" 2>/dev/null)
}

# A dependency named regex in the crate manifest or the lock file. No line of
# a manifest is skipped as a comment.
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

# The paths below are not repository content. The derivation builds the same
# source set out of the same four names, so a local run and the build agree.
while IFS= read -r file; do
  [ -n "$file" ] || continue
  [ "$file" = "$self" ] && continue
  kind=$(kind_of "$file")
  case "$kind" in
    nix)
      scan_patterns "$file" nix "$nix_banned"
      scan_patterns "$file" nix "$shell_banned"
      scan_tool "$file" nix grep
      scan_tool "$file" nix sed
      ;;
    shell)
      scan_patterns "$file" shell "$shell_banned"
      scan_tool "$file" shell grep
      scan_tool "$file" shell sed
      ;;
    rust)
      scan_patterns "$file" rust "$rust_banned"
      ;;
    manifest)
      scan_dependencies "$file"
      ;;
    *) : ;;
  esac
done < <(cd "$root" && find . -type f \
  -not -path './.git' -not -path './.git/*' \
  -not -path './.codegraph' -not -path './.codegraph/*' \
  -not -path './target' -not -path './target/*' \
  -not -path './.direnv' -not -path './.direnv/*' \
  -printf '%P\n' | LC_ALL=C sort)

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
