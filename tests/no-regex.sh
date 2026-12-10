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
# dereference in Rust. Markdown has no comment skip at all. The manifest rule
# has no comment skip: a line of a crate manifest or of the lock file is
# always read as content; other TOML and lock files skip only a leading "#".
#
# What this scan cannot decide, and does not try to: an unknown long option, an
# exotic quoting form, a value computed at run time, or a command whose name is
# built by expansion. It is a lint plus review, not a
# proof; the review half is what catches what the scan cannot.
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

# The long spellings of the same options, per tool.
banned_long_grep="--extended-regexp --perl-regexp --only-matching"
banned_long_sed="--regexp-extended"

# Options that consume the next token. The value is never read as an option, so
# a pattern that happens to spell -F or -E can neither vouch for nor condemn
# the invocation that carries it. Per-tool tables live in check_invocation.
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

# Gitignored local artefacts and credential files: never scan them, so a local
# run agrees with the derivation's source set.
is_artefact() { # basename
  case "$1" in
    .DS_Store) return 0 ;;
    result) return 0 ;;
    result-*) return 0 ;;
    .env) return 0 ;;
    .env.*) 
      case "$1" in
        .env.example|.env.sample) return 1 ;;
        *) return 0 ;;
      esac
      ;;
    *.token) return 0 ;;
    *.pat) return 0 ;;
    *~) return 0 ;;
    *.swp) return 0 ;;
    *.swo) return 0 ;;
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
  case "${body#*'*/'}" in
    *[![:space:]]*) return 1 ;;
  esac
  return 0
}

# The comment rule is per file kind. Shell comments open with "#" and nothing
# else; Nix and Rust add a whole-line block comment; the manifest rule and the
# unclassified files have no comment skip at all.
is_comment() { # kind, text with leading blanks already removed
  case "$1" in
    shell|toml)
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
    markdown|other|manifest)
      return 1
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

# Lex the arguments of one invocation into one token per line, stopping at the
# first unquoted command or comment separator. Quotes, backslash escapes and
# command substitutions are treated as opaque, so a separator or a blank that
# sits inside them never ends a token or cuts the invocation.
lex_invocation() { # text
  local s=$1
  local i=0 len=${#s}
  local token="" in_sq=0 in_dq=0 esc=0
  local c next depth
  while [ "$i" -lt "$len" ]; do
    c=${s:$i:1}
    if [ "$esc" = 1 ]; then
      token="$token$c"; esc=0; i=$((i + 1)); continue
    fi
    if [ "$in_sq" = 1 ]; then
      token="$token$c"
      [ "$c" = "'" ] && in_sq=0
      i=$((i + 1)); continue
    fi
    if [ "$in_dq" = 1 ]; then
      case "$c" in
        '"') in_dq=0; token="$token$c" ;;
        \\) esc=1; token="$token$c" ;;
        '$')
          token="$token$c"
          if [ "${s:$((i + 1)):1}" = "(" ]; then
            # Copy the command substitution verbatim, tracking nesting.
            token="$token("
            i=$((i + 2)); depth=1
            while [ "$i" -lt "$len" ] && [ "$depth" -gt 0 ]; do
              c=${s:$i:1}
              token="$token$c"
              case "$c" in
                "'") # single-quoted run inside: copy to its close
                  i=$((i + 1))
                  while [ "$i" -lt "$len" ]; do
                    c=${s:$i:1}; token="$token$c"; i=$((i + 1))
                    [ "$c" = "'" ] && break
                  done
                  continue
                  ;;
                '"')
                  token="$token$c"; i=$((i + 1))
                  while [ "$i" -lt "$len" ]; do
                    c=${s:$i:1}; token="$token$c"; i=$((i + 1))
                    case "$c" in
                      '"') break ;;
                      \\)
                        c=${s:$i:1}; token="$token$c"; i=$((i + 1)) ;;
                    esac
                  done
                  continue
                  ;;
                '(') depth=$((depth + 1)) ;;
                ')') depth=$((depth - 1)) ;;
              esac
              i=$((i + 1))
            done
            continue
          fi
          ;;
        *) token="$token$c" ;;
      esac
      i=$((i + 1)); continue
    fi
    # Not inside quotes.
    case "$c" in
      "'") in_sq=1; token="$token$c" ;;
      '"') in_dq=1; token="$token$c" ;;
      \\) esc=1; token="$token$c" ;;
      ' '|$'\t')
        if [ -n "$token" ]; then printf '%s\n' "$token"; token=""; fi
        ;;
      '|' | ';' | '&' | ')' | '`' | '#')
        if [ -n "$token" ]; then printf '%s\n' "$token"; fi
        return 0
        ;;
      '<' | '>')
        # Redirection: if the token accumulated so far is a pure fd number,
        # it is the IO_NUMBER of the redirection, not an option: drop it.
        case "$token" in
          [0-9]*) token="" ;;
        esac
        if [ -n "$token" ]; then printf '%s\n' "$token"; token=""; fi
        # match multi-char operators BEFORE advancing
        op=${s:$i:3}
        case "$op" in
          '<<<') i=$((i + 3)) ;;
          *)
            op2=${s:$i:2}
            case "$op2" in
              '>>'|'<<'|'<&'|'>&'|'<>') i=$((i + 2)) ;;
              *) i=$((i + 1)) ;;
            esac
            ;;
        esac
        # attached target (e.g. </dev/null), stopping at a separator
        attached=0
        while [ "$i" -lt "$len" ]; do
          c=${s:$i:1}
          case "$c" in
            ' '|$'\t'|'|'|';'|'&'|')'|'`'|'#'|'<'|'>') break ;;
          esac
          attached=1
          i=$((i + 1))
        done
        # skip whitespace
        while [ "$i" -lt "$len" ]; do
          c=${s:$i:1}
          case "$c" in ' '|$'\t') i=$((i + 1)) ;; *) break ;; esac
        done
        # skip the separate target word only if no attached target was present
        if [ "$attached" = 0 ]; then
          while [ "$i" -lt "$len" ]; do
            c=${s:$i:1}
            case "$c" in ' '|$'\t'|'|'|';'|'&'|')'|'`'|'#'|'<'|'>') break ;; esac
            i=$((i + 1))
          done
        fi
        continue
        ;;
      '$')
        token="$token$c"
        if [ "${s:$((i + 1)):1}" = "(" ]; then
          token="$token("
          i=$((i + 2)); depth=1
          while [ "$i" -lt "$len" ] && [ "$depth" -gt 0 ]; do
            c=${s:$i:1}; token="$token$c"
            case "$c" in
              "'")
                i=$((i + 1))
                while [ "$i" -lt "$len" ]; do
                  c=${s:$i:1}; token="$token$c"; i=$((i + 1))
                  [ "$c" = "'" ] && break
                done
                continue
                ;;
              '"')
                i=$((i + 1))
                while [ "$i" -lt "$len" ]; do
                  c=${s:$i:1}; token="$token$c"; i=$((i + 1))
                  case "$c" in
                    '"') break ;;
                    \\) c=${s:$i:1}; token="$token$c"; i=$((i + 1)) ;;
                  esac
                done
                continue
                ;;
              '(') depth=$((depth + 1)) ;;
              ')') depth=$((depth - 1)) ;;
            esac
            i=$((i + 1))
          done
          continue
        fi
        ;;
      *) token="$token$c" ;;
    esac
    i=$((i + 1))
  done
  if [ -n "$token" ]; then printf '%s\n' "$token"; fi
}
# One invocation of the search tool or of the stream editor. The remainder of
# the line is cut at the earliest unquoted command or comment separator first,
# so a -F that belongs to another command, to a trailing comment or to the
# pattern itself cannot vouch for this invocation. What is left has to carry -F
# or --fixed-strings among its leading option tokens, and no banned option.
check_invocation() { # path, line, tool, text after the tool name
  file=$1; line=$2; tool=$3
  shift 3
  remainder=$*

  if [ "$tool" = grep ]; then
    banned=$grep_banned_short
    need_fixed=1
    value_opts="e f m A B C D d"
    long_value_opts="$long_with_value --exclude-dir"
    banned_long=$banned_long_grep
  else
    banned=$sed_banned_short
    need_fixed=0
    value_opts="e f l"
    long_value_opts="--expression --file --line-length"
    banned_long=$banned_long_sed
  fi

  fixed=0
  bad=""

  # Lex into tokens up to the first unquoted separator.
  tokens=$(lex_invocation "$remainder")

  # Scan every option token up to --; do not stop at positional tokens (GNU
  # permutes options). Skip redirections. Value-taking options consume their
  # argument, so it is never read as an option.
  in_opts=1
  skip_next=0
  while IFS= read -r tok; do
    [ -n "$tok" ] || continue
    if [ "$skip_next" = 1 ]; then skip_next=0; continue; fi
    if [ "$in_opts" = 0 ]; then continue; fi
    utok=$(unquote_token "$tok")
    case "$utok" in
      --) in_opts=0; continue ;;
    esac
    if is_redirection "$utok"; then continue; fi
    case "$utok" in
      --*)
        name=${utok%%=*}
        for bl in $banned_long; do
          case "$bl" in
            "$name") bad="$bad $bl"; break ;;
          esac
          case "$bl" in
            "$name"*)
              matches=0
              for bl2 in $banned_long; do
                case "$bl2" in "$name"*) matches=$((matches + 1)) ;; esac
              done
              if [ "$matches" = 1 ]; then bad="$bad $bl"; fi
              ;;
          esac
        done
        if [ "$name" = "--fixed-strings" ]; then fixed=1; fi
        if in_list "$name" "$long_value_opts"; then
          case "$utok" in
            *=*) : ;;
            *) skip_next=1 ;;
          esac
        fi
        ;;
      -?*)
        cluster=${utok#-}
        while [ -n "$cluster" ]; do
          c=${cluster%"${cluster#?}"}
          cluster=${cluster#?}
          if in_list "$c" "$value_opts"; then
            if [ -z "$cluster" ]; then skip_next=1; fi
            break
          fi
          if in_list "$c" "$banned"; then bad="$bad $c"; fi
          if [ "$c" = F ]; then fixed=1; fi
        done
        ;;
      *)
        # positional token: keep scanning (permutation)
        ;;
    esac
  done <<< "$tokens"

  if [ -n "$bad" ]; then
    uniq=""
    for b in $bad; do
      case " $uniq " in *" $b "*) : ;; *) uniq="$uniq $b" ;; esac
    done
    record "$file" "$line" "$tool with a banned option (${uniq# })"
    return
  fi
  if [ "$need_fixed" = 1 ] && [ "$fixed" = 0 ]; then
    record "$file" "$line" "grep without -F"
  fi
}

# Unquote a single token: strip one layer of surrounding quotes and resolve
# backslash escapes outside quotes.
unquote_token() {
  local t=$1
  local out="" in_sq=0 in_dq=0 esc=0 i=0 c
  while [ "$i" -lt "${#t}" ]; do
    c=${t:$i:1}
    if [ "$esc" = 1 ]; then
      out="$out$c"; esc=0; i=$((i + 1)); continue
    fi
    if [ "$in_sq" = 1 ]; then
      if [ "$c" = "'" ]; then in_sq=0; else out="$out$c"; fi
      i=$((i + 1)); continue
    fi
    if [ "$in_dq" = 1 ]; then
      case "$c" in
        '"') in_dq=0; out="$out$c"; i=$((i + 1)); continue ;;
        \\)
          case "${t:$((i + 1)):1}" in
            '"'|\\|'$'|'`')
              i=$((i + 1))
              out="$out${t:$i:1}"
              i=$((i + 1))
              continue
              ;;
            *) out="$out$c"; i=$((i + 1)); continue ;;
          esac
          ;;
        *) out="$out$c"; i=$((i + 1)); continue ;;
      esac
    fi
    case "$c" in
      "'") in_sq=1 ;;
      '"') in_dq=1 ;;
      \\) esc=1 ;;
      *) out="$out$c" ;;
    esac
    i=$((i + 1))
  done
  printf '%s' "$out"
}

is_redirection() {
  case "$1" in
    [0-9]*'<'*|[0-9]*'>'*|'<'*|'>'*) return 0 ;;
  esac
  return 1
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
      # The name has to be followed by a blank, a tab, a closing quote and
      # then a blank, or a redirection or a line continuation attached to it.
      args=$after
      case "$args" in
        '"'*|"'"*) args=${args#?} ;;
      esac
      case "$args" in
        ' '*|$'\t'*|'<'*|'>'*|\\*) : ;;
        *) continue ;;
      esac
      check_invocation "$file" "$line" "$tool" "$args"
    done
  done < <(
    # Join backslash-continued lines, keeping the first line's number, so a
    # banned option on a continuation line is not invisible.
    {
    lineno=0
    pending=
    pending_lineno=0
    while IFS= read -r raw || [ -n "$raw" ]; do
      lineno=$((lineno + 1))
      if [ -z "$pending" ]; then
        pending=$raw
        pending_lineno=$lineno
      else
        pending=$pending$raw
      fi
      # Count trailing backslashes: an odd count continues the line; an
      # even count (an escaped backslash) does not. A comment line never
      # continues onto the next physical line, even when it ends in a
      # backslash.
      trimmed=${pending#"${pending%%[![:space:]]*}"}
      if is_comment "$kind" "$trimmed"; then
        printf '%s:%s\n' "$pending_lineno" "$pending"
        pending=
        continue
      fi
      odd=0
      tmp=$pending
      while :; do
        case "$tmp" in
          *\\) odd=$((1 - odd)); tmp=${tmp%\\} ;;
          *) break ;;
        esac
      done
      if [ "$odd" = 1 ]; then
        pending=${pending%\\}
        continue
      fi
      printf '%s:%s\n' "$pending_lineno" "$pending"
      pending=
    done < "$root/$file"
    if [ -n "$pending" ]; then
      printf '%s:%s\n' "$pending_lineno" "$pending"
    fi
  } | grep -F -- "$tool" 2>/dev/null
)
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

# Pure data files that are never scanned, even when unclassified.
is_exempt() { # path
  case "$1" in
    LICENSE|LICENSE.*|COPYING|COPYING.*) return 0 ;;
    *.png|*.jpg|*.jpeg|*.gif|*.ico|*.svg) return 0 ;;
    *.woff|*.woff2|*.ttf|*.otf) return 0 ;;
  esac
  return 1
}

# The report-generating text tool and its variants. Matched as whole words
# (preceded by a non-word character, followed by a blank or end of line), so
# that a substring inside a hash or an identifier does not fire.
scan_awk() { # path, kind
  file=$1
  kind=$2
  for tool in awk gawk mawk nawk; do
    while IFS= read -r hit; do
      [ -n "$hit" ] || continue
      line=${hit%%:*}
      text=${hit#*:}
      trimmed=${text#"${text%%[![:space:]]*}"}
      is_comment "$kind" "$trimmed" && continue
      case "$text" in
        *no-regex-ok*) markers=$((markers + 1)); continue ;;
      esac
      # Loop over every occurrence on the line, as scan_tool does.
      rest=$text
      while :; do
        case "$rest" in
          *"$tool"*) : ;;
          *) break ;;
        esac
        before=${rest%%"$tool"*}
        after=${rest#*"$tool"}
        rest=$after
        if [ -n "$before" ]; then
          case "${before: -1}" in
            [A-Za-z0-9_]) continue ;;
          esac
        fi
        case "$after" in
          ' '*|$'\t'*|''|';'*|'|'*|'&'*|')'*|'`'*|'#'*|'<'*|'>'*|\\*|'/'*) : ;;
          '"'*) : ;;
          "'"*) : ;;
          *) continue ;;
        esac
        record "$file" "$line" "$tool"
        # Only record once per line per tool to avoid spam; but scan_tool
        # records per occurrence. Keep parity: record per occurrence.
      done
    done < <(grep -Fn -- "$tool" "$root/$file" 2>/dev/null)
  done
}

# A dependency named regex in a TOML or lock file other than Cargo's: the
# engine's name anywhere on a line, with a # comment skip.
scan_dependencies_toml() { # path
  file=$1
  while IFS= read -r hit; do
    [ -n "$hit" ] || continue
    line=${hit%%:*}
    text=${hit#*:}
    trimmed=${text#"${text%%[![:space:]]*}"}
    is_comment toml "$trimmed" && continue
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
    Cargo.toml|*/Cargo.toml|Cargo.lock|*/Cargo.lock) printf 'manifest' ;;
    *.toml|*.lock) printf 'toml' ;;
    *.yml|*.yaml) printf 'shell' ;;
    Dockerfile*|*/Dockerfile*) printf 'shell' ;;
    *.md) printf 'markdown' ;;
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
  base=${file##*/}
  is_artefact "$base" && continue
  kind=$(kind_of "$file")
  case "$kind" in
    nix)
      scan_patterns "$file" nix "$nix_banned"
      scan_patterns "$file" nix "$shell_banned"
      scan_tool "$file" nix grep
      scan_tool "$file" nix sed
      scan_awk "$file" nix
      ;;
    shell)
      scan_patterns "$file" shell "$shell_banned"
      scan_tool "$file" shell grep
      scan_tool "$file" shell sed
      scan_awk "$file" shell
      ;;
    markdown)
      # No comment skip: a # heading is not a comment. Fenced code blocks are
      # not language-checked today; only the shell rules apply to every line.
      scan_patterns "$file" markdown "$shell_banned"
      scan_tool "$file" markdown grep
      scan_tool "$file" markdown sed
      scan_awk "$file" markdown
      ;;
    rust)
      scan_patterns "$file" rust "$rust_banned"
      ;;
    manifest)
      scan_dependencies "$file"
      ;;
    toml)
      scan_dependencies_toml "$file"
      ;;
    other)
      if is_exempt "$file"; then :; else
        scan_patterns "$file" other "$shell_banned"
        scan_tool "$file" other grep
        scan_tool "$file" other sed
        scan_awk "$file" other
      fi
      ;;
  esac
done < <(cd "$root" && find . -type f \
  -not -path './.git' -not -path './.git/*' \
  -not -path './.codegraph' -not -path './.codegraph/*' \
  -not -path './target' -not -path './target/*' \
  -not -path './.direnv' -not -path './.direnv/*' \
  -not -path '*/.aws' -not -path '*/.aws/*' \
  -not -path '*/.agents' -not -path '*/.agents/*' \
  -not -path '*/.codex' -not -path '*/.codex/*' \
  -not -path '*/__pycache__' -not -path '*/__pycache__/*' \
  -not -path '*/.pytest_cache' -not -path '*/.pytest_cache/*' \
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
