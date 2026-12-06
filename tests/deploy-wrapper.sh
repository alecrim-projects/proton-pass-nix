#!/usr/bin/env bash
set -euo pipefail

wrapper="$(realpath "$(dirname "$0")/../bin/proton-pass-deploy")"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
export FIXTURE="$work"
export PATH="$work/bin:$PATH"

mkdir -p "$work"/{bin,secrets,apply/bin,restart/bin,cli/bin,system/bin,system/sw/bin,bundle}
ln -s "$work/apply" "$work/secrets/apply"
ln -s "$work/restart" "$work/secrets/restart"
ln -s "$work/cli" "$work/secrets/cli"
printf '%s\t%s\n' 'Demo Vault' 'Demo Item' > "$work/secrets/grants"
ln -s "$work/secrets" "$work/bundle/secrets"
ln -s "$work/system" "$work/bundle/system"
printf '%s\n' 'pst_test::key' > "$work/token"
chmod 600 "$work/token"

cat > "$work/bin/nix" <<'MOCK'
#!/usr/bin/env bash
set -eu
case "$1" in
  build)
    test "$2" = --no-update-lock-file
    test "$3" = --out-link
    printf '%s\n' build >> "$FIXTURE/events"
    case "$6" in
      '.#nixosConfigurations."test".config.system.build.protonPassDeployment') link=bundle ;;
      '.#nixosConfigurations."test".config.system.build.protonPassSecrets') link=secrets ;;
      *) exit 1 ;;
    esac
    ln -s "$FIXTURE/$link" "$4"
    # Replace the token path while the wrapper is building.
    if [[ -n "${SWAP_TOKEN:-}" ]]; then
      printf '%s\n' 'pst_swapped::key' > "$FIXTURE/swapped"
      chmod 600 "$FIXTURE/swapped"
      mv -fT "$FIXTURE/swapped" "$SWAP_TOKEN"
    fi
    ;;
  copy)
    test "$3" = ssh://deployer@test
    printf '%s\n' copy >> "$FIXTURE/events"
    printf '%s\n' "${@:4}" > "$FIXTURE/copied"
    ;;
  *) exit 1 ;;
esac
MOCK
cat > "$work/bin/sudo" <<'MOCK'
#!/usr/bin/env bash
set -eu
if [[ "$1" == -v ]]; then exit 0; fi
test "$1" = -n
shift
exec "$@"
MOCK
cat > "$work/bin/ssh" <<'MOCK'
#!/usr/bin/env bash
set -eu
test "$1 $2 $3 $4" = '-o BatchMode=yes -T deployer@test'
shift 4
exec "$@"
MOCK
cat > "$work/apply/bin/proton-pass-apply" <<'MOCK'
#!/usr/bin/env bash
set -eu
printf '%s\n' apply >> "$FIXTURE/events"
test "$(cat)" = pst_test::key
test "${FAIL_INSTALL:-0}" = 0
if [[ $# -gt 0 ]]; then
  test "$*" = --report-changes
  printf '%s\n' compare >> "$FIXTURE/events"
  if [[ "${UNCHANGED:-0}" == 0 ]]; then
    # The target records the restart before it publishes the files.
    printf '%s\n' consumer.service >> "$FIXTURE/pending"
    printf '%s\n' consumer.service
  fi
fi
MOCK
cat > "$work/restart/bin/proton-pass-restart-pending" <<'MOCK'
#!/usr/bin/env bash
set -eu
test $# = 0
token-fd-closed $$
printf '%s\n' pending >> "$FIXTURE/events"
if [[ -s "$FIXTURE/pending" ]]; then
  systemctl try-restart -- "$(sort -u "$FIXTURE/pending")"
  rm "$FIXTURE/pending"
fi
MOCK
cat > "$work/bin/systemctl" <<'MOCK'
#!/usr/bin/env bash
set -eu
test "$*" = 'try-restart -- consumer.service'
printf '%s\n' restart >> "$FIXTURE/events"
test "${FAIL_RESTART:-0}" = 0
MOCK
cat > "$work/cli/bin/pass-cli" <<'MOCK'
#!/usr/bin/env bash
set -eu
case "$1" in
  info)
    printf '%s\n' info >> "$FIXTURE/events"
    [[ "${LOGGED_OUT:-0}" == 0 || -f "$FIXTURE/authenticated" ]]
    exit
    ;;
  login)
    token-fd-closed $$
    printf '%s\n' login >> "$FIXTURE/events"
    touch "$FIXTURE/authenticated"
    exit
    ;;
esac
test "$1" = pat
case "$2" in
  create)
    test "$3" = --name
    test "$5 $6 $7 $8" = '--expiration 1h --output human'
    # The grants must already be on stderr when the token is created.
    if [[ -n "${NOTICE_FILE:-}" ]]; then
      grep -qFx "  vault 'Demo Vault', item 'Demo Item'" "$NOTICE_FILE"
    fi
    printf '%s' "$4" > "$FIXTURE/issued"
    printf '%s\n' create >> "$FIXTURE/events"
    printf '%s\n' 'PROTON_PASS_PERSONAL_ACCESS_TOKEN=pst_test::key'
    ;;
  list)
    printf '%s\n' list >> "$FIXTURE/events"
    printf -- '- [demo-id]: %s (expires: soon)\n' "$(cat "$FIXTURE/issued")"
    ;;
  access)
    test "$3 $4 $5" = 'grant --personal-access-token-id demo-id'
    test "$6" = --vault-name
    test "$7" = 'Demo Vault'
    test "$8" = --item-title
    test "$9" = 'Demo Item'
    test "${10} ${11}" = '--role viewer'
    printf '%s\n' grant >> "$FIXTURE/events"
    test "${FAIL_GRANT:-0}" = 0
    ;;
  delete)
    test "$3 $4" = '--personal-access-token-id demo-id'
    printf '%s\n' revoke >> "$FIXTURE/events"
    test "${FAIL_REVOKE:-0}" = 0
    rm "$FIXTURE/issued"
    ;;
  *) exit 1 ;;
esac
MOCK
cat > "$work/system/sw/bin/nix-env" <<'MOCK'
#!/usr/bin/env bash
set -eu
test "$*" = "--profile /nix/var/nix/profiles/system --set $FIXTURE/system"
token-fd-closed $$
printf '%s\n' profile >> "$FIXTURE/events"
MOCK
cat > "$work/system/bin/switch-to-configuration" <<'MOCK'
#!/usr/bin/env bash
set -eu
test "$1" = switch
token-fd-closed $$
printf '%s\n' switch >> "$FIXTURE/events"
MOCK
# Commands after apply, and login, must not inherit the token file descriptor.
cat > "$work/bin/token-fd-closed" <<'MOCK'
#!/usr/bin/env bash
set -eu
for fd in "/proc/$1/fd/"*; do
  target="$(readlink "$fd" || true)"
  if [[ "$target" == "$FIXTURE"/token* ]]; then
    echo "Process $1 holds the token file as $fd" >&2
    exit 1
  fi
done
MOCK
chmod +x "$work"/{bin/*,apply/bin/*,restart/bin/*,cli/bin/*,system/bin/*,system/sw/bin/*}

assert_events() {
  diff -u <(printf '%s\n' "$@") "$work/events"
  rm "$work/events"
}

ln -s "$work/cli/bin/pass-cli" "$work/bin/pass-cli"
# Issuance must use the controller CLI even when the bundle contains a different CLI.
mkdir -p "$work/other-cli/bin"
cat > "$work/other-cli/bin/pass-cli" <<'MOCK'
#!/usr/bin/env bash
exit 99
MOCK
chmod +x "$work/other-cli/bin/pass-cli"
ln -sfn "$work/other-cli" "$work/secrets/cli"
"$wrapper" login .#test
assert_events build login
"$wrapper" switch .#test --token-file "$work/token"
assert_events build apply profile switch
"$wrapper" login .#test --token-file "$work/token"
assert_events build login

# The token file is opened once, before the build, and that descriptor is sent.
cp -p "$work/token" "$work/token-original"
SWAP_TOKEN="$work/token" "$wrapper" switch .#test --token-file "$work/token"
assert_events build apply profile switch
grep -qx 'pst_swapped::key' "$work/token"
mv -fT "$work/token-original" "$work/token"
# Symlinked token files are accepted, and replacing the link has no effect.
cp -p "$work/token" "$work/token-target"
ln -s "$work/token-target" "$work/token-link"
SWAP_TOKEN="$work/token-link" "$wrapper" switch .#test --token-file "$work/token-link"
assert_events build apply profile switch
test ! -L "$work/token-link"
rm "$work/token-link" "$work/token-target"
# Group-readable files are accepted.
chmod 640 "$work/token"
"$wrapper" switch .#test --token-file "$work/token"
assert_events build apply profile switch
# Others' access, group write, other owners and non-regular files are rejected
# before anything is built.
reject_token() {
  if "$wrapper" switch .#test --token-file "$1" 2>"$work/error"; then exit 1; fi
  test ! -e "$work/events"
  grep -q "$2" "$work/error"
}
chmod 644 "$work/token"
reject_token "$work/token" 'not be accessible to others'
chmod 604 "$work/token"
reject_token "$work/token" 'not be accessible to others'
chmod 620 "$work/token"
reject_token "$work/token" 'writable by its group'
chmod 600 "$work/token"
reject_token "$work/missing" 'Supply a readable'
reject_token /dev/null 'regular file'
mkdir -p "$work/other-owner"
real_stat="$(type -P stat)"
cat > "$work/other-owner/stat" <<MOCK
#!/usr/bin/env bash
set -eu
read -r _ mode < <("$real_stat" "\$@")
printf '%s %s\n' 4242 "\$mode"
MOCK
chmod +x "$work/other-owner/stat"
PATH="$work/other-owner:$PATH" reject_token "$work/token" 'owned by you or root'

# The host and each granted vault/item pair reach stderr before issuance, and
# stdout carries only what the target reports.
export NOTICE_FILE="$work/error"
"$wrapper" switch .#test >"$work/output" 2>"$work/error"
assert_events build info create list grant apply revoke profile switch
test ! -s "$work/output"
grep -qFx "Issuing a one-hour Proton Pass token for host 'test' with read access to every field of:" "$work/error"
grep -qFx "  vault 'Demo Vault', item 'Demo Item'" "$work/error"
issuance="$(realpath "$(dirname "$0")/../bin/proton-pass-issuance.sh")"
(
  # shellcheck source=bin/proton-pass-issuance.sh
  source "$issuance"
  # shellcheck disable=SC2016
  with_proton_pat "$work/cli/bin/pass-cli" "$work/secrets/grants" test \
    bash -c 'test "$(cat)" = pst_test::key; printf "%s\n" consumer.service'
) >"$work/output" 2>"$work/error"
assert_events create list grant revoke
cmp <(printf consumer.service) "$work/output"
test "$(grep -c '^  vault ' "$work/error")" = 1
# Names are quoted so their boundaries are visible, and control characters are
# escaped rather than sent to the terminal.
printf '%s\t%s\n' 'Demo Vault' 'Demo Item' $'Bad\e]0;x\a' $'Item\r' \
  'A, item B' 'Trail ' "O'Brien" Item > "$work/hostile-grants"
if (
  # shellcheck source=bin/proton-pass-issuance.sh
  source "$issuance"
  with_proton_pat "$work/cli/bin/pass-cli" "$work/hostile-grants" test true
) >"$work/output" 2>"$work/error"; then exit 1; fi
assert_events create list grant revoke
test ! -s "$work/output"
if LC_ALL=C grep -q $'[\e\a\r]' "$work/error"; then exit 1; fi
grep -qFx "  vault \$'Bad\\E]0;x\\a', item \$'Item\\r'" "$work/error"
grep -qFx "  vault 'A, item B', item 'Trail '" "$work/error"
grep -qFx "  vault 'O'\\''Brien', item 'Item'" "$work/error"
# Names printable in the operator's locale are shown as written; control
# characters, C1 controls and invalid sequences are still escaped.
printf '%s\t%s\n' 'Demo Vault' 'Demo Item' 'Produção' 'Câmeras' $'Bad\e]0;x\a' $'Item\r' \
  $'In\xffvalid' $'C1\xc2\x9bx' > "$work/accented-grants"
notice_in_locale() {
  if (
    # shellcheck source=bin/proton-pass-issuance.sh
    source "$issuance"
    LC_ALL=$1 with_proton_pat "$work/cli/bin/pass-cli" "$work/accented-grants" test true
  ) >"$work/output" 2>"$work/error"; then exit 1; fi
  assert_events create list grant revoke
  test ! -s "$work/output"
  if LC_ALL=C grep -q $'[\e\a\r]\|\xc2\x9b' "$work/error"; then exit 1; fi
  grep -qFx "  vault \$'Bad\\E]0;x\\a', item \$'Item\\r'" "$work/error"
  grep -qFx "  vault \$'In\\377valid', item \$'C1\\302\\233x'" "$work/error"
}
utf8_locale=
for candidate in C.UTF-8 C.utf8 en_US.UTF-8 en_US.utf8; do
  if LC_ALL=$candidate bash -c '[[ $1 =~ ^[[:print:]]$ ]]' _ 'ç' 2>/dev/null; then
    utf8_locale=$candidate
    break
  fi
done
if [[ -n "$utf8_locale" ]]; then
  notice_in_locale "$utf8_locale"
  grep -qFx "  vault 'Produção', item 'Câmeras'" "$work/error"
else
  echo "Skipping the accented grant notice test: no UTF-8 locale is available" >&2
fi
notice_in_locale C
grep -qFx "  vault \$'Produ\\303\\247\\303\\243o', item \$'C\\303\\242meras'" "$work/error"
unset NOTICE_FILE

"$wrapper" switch .#test --target deployer@test
assert_events build info copy create list grant apply revoke profile switch
"$wrapper" rotate .#test --target deployer@test
assert_events build info copy create list grant apply compare revoke pending restart
diff -u <(printf '%s\n' "$work/apply" "$work/restart") "$work/copied"
# The restart step runs after apply, so it must not inherit the token file.
"$wrapper" rotate .#test --token-file "$work/token"
assert_events build apply compare pending restart

if FAIL_GRANT=1 "$wrapper" switch .#test; then exit 1; fi
assert_events build info create list grant revoke
if FAIL_INSTALL=1 "$wrapper" switch .#test; then exit 1; fi
assert_events build info create list grant apply revoke
if FAIL_REVOKE=1 "$wrapper" switch .#test; then exit 1; fi
assert_events build info create list grant apply revoke revoke

UNCHANGED=1 "$wrapper" rotate .#test
assert_events build info create list grant apply compare revoke pending
if FAIL_RESTART=1 "$wrapper" rotate .#test; then exit 1; fi
assert_events build info create list grant apply compare revoke pending restart
UNCHANGED=1 "$wrapper" rotate .#test
assert_events build info create list grant apply compare revoke pending restart

# A rotation that fails after publishing is finished by a retry that finds no
# changed files.
if FAIL_REVOKE=1 "$wrapper" rotate .#test; then exit 1; fi
assert_events build info create list grant apply compare revoke revoke
UNCHANGED=1 "$wrapper" rotate .#test
assert_events build info create list grant apply compare revoke pending restart
test ! -e "$work/pending"

# Without a restart entry, rotate stops before it issues a token.
rm "$work/secrets/restart"
if "$wrapper" rotate .#test 2>"$work/error"; then exit 1; fi
assert_events build info
grep -q 'cannot record pending restarts' "$work/error"
ln -s "$work/restart" "$work/secrets/restart"

rm -f "$work/authenticated"
if LOGGED_OUT=1 "$wrapper" switch .#test --target deployer@test </dev/null 2>"$work/error"; then exit 1; fi
assert_events build info
grep -q 'No usable Proton Pass session' "$work/error"

printf 'yes\n' | LOGGED_OUT=1 script -q -e -c "'$wrapper' rotate .#test --target deployer@test" /dev/null
assert_events build info login info copy create list grant apply compare revoke pending restart

rm "$work/bin/pass-cli"
ln -sfn "$work/cli" "$work/secrets/cli"
for tool in bash env mktemp rm ln touch; do
  ln -s "$(type -P "$tool")" "$work/bin/$tool"
done
PATH="$work/bin" "$wrapper" login .#test
assert_events build login
