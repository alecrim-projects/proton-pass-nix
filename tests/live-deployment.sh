#!/usr/bin/env bash
set -euo pipefail

bundle=$1
if [[ -z "${PROTON_PASS_TEST_PAT:-}" ]]; then
  echo "Set PROTON_PASS_TEST_PAT in the proton-pass-demo environment." >&2
  exit 1
fi
token=$PROTON_PASS_TEST_PAT
unset PROTON_PASS_TEST_PAT

# This test owns the runtime directory on a fresh GitHub-hosted runner.
base=/var/lib/proton-pass-secrets
if sudo -n test -e "$base" || sudo -n test -L "$base"; then
  echo "The live deployment test requires a clean runner." >&2
  exit 1
fi
trap 'sudo -n rm -rf -- "$base"' EXIT

apply="$bundle/apply/bin/proton-pass-apply"
set_path="$(cat "$bundle/installed-path")"
assert_secret() {
  local path="$set_path/demo"
  test "$(sudo -n stat -c '%a %U:%G' "$path")" = '400 root:root'
  if ! sudo -n cat "$path" | cmp -s - <(printf '%s' 'proton-pass-nix-ci-fixture-v1'); then
    echo "The rendered file is not exactly the fixture value with no final newline." >&2
    exit 1
  fi
}

# The template has no final newline and the fixture value has no line break.
# The module's line-break guard counts on pass-cli inject keeping every byte
# outside the placeholder, so a rejection here means that assumption broke.
if ! printf '%s\n' "$token" | sudo -n "$apply"; then
  echo "The first deployment failed. If the renderer reported a line break, pass-cli inject changed bytes outside the placeholder and the multiline guard in module.nix needs revisiting." >&2
  exit 1
fi
assert_secret
before="$(readlink "$set_path")"

if rejection="$(printf '%s\n' invalid | sudo -n "$apply" 2>&1)"; then
  echo "The real CLI accepted an invalid token." >&2
  exit 1
fi
if [[ "$rejection" != "Proton Pass token login failed" ]]; then
  echo "The malformed PAT test failed for a reason other than token rejection." >&2
  exit 1
fi
test "$(readlink "$set_path")" = "$before"
assert_secret
echo "Malformed PAT rejected. The installed secret files were preserved."

printf '%s\n' "$token" | sudo -n "$apply"
unset token
test "$(readlink "$set_path")" != "$before"
assert_secret
