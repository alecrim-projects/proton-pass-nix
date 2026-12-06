#!/usr/bin/env bash
set -euo pipefail

entrypoint="$(realpath "$(dirname "$0")/../runner/entrypoint.sh")"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
token="AAAA-registration-token-$$"

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

# Stubs record their arguments (one per line), their environment, and every
# readable process command line, so a token on any command line is visible.
cat > "$work/stub" <<'STUB'
#!/usr/bin/env bash
set -eu
name=$(basename "$0")
printf '%s\n' "$@" > "$name.args"
env > "$name.env"
cat /proc/[0-9]*/cmdline 2>/dev/null | tr '\0' '\n' > "$name.cmdlines" || true
STUB
chmod +x "$work/stub"

# Wrappers that exec another command, such as env, would hold the token in
# their own arguments only until they exec, which is over before config.sh can
# look. Put logging shims for them first on the entrypoint's PATH so every
# invocation is recorded before it hands over to the real program.
mkdir "$work/shims"
for wrapper in env nohup setsid timeout stdbuf nice xargs sudo runuser su; do
  real=$(type -P "$wrapper") || continue
  cat > "$work/shims/$wrapper" <<SHIM
#!/bin/sh
printf '%s\n' "$wrapper" "\$@" >> '$work/wrapper-args'
exec '$real' "\$@"
SHIM
  chmod +x "$work/shims/$wrapper"
done
[[ -x "$work/shims/env" ]] || fail "env not found on PATH"
touch "$work/wrapper-args"

# Run the entrypoint in a fresh directory with stub config.sh and run.sh.
run_entrypoint() {
  local dir="$1" input="$2"
  shift 2
  rm -rf "$dir"
  mkdir -p "$dir"
  cp "$work/stub" "$dir/config.sh"
  cp "$work/stub" "$dir/run.sh"
  (cd "$dir" && printf '%s' "$input" | env -i PATH="$work/shims:$PATH" RUNNER_NAME=test-runner "$@" \
    bash "$entrypoint") > "$dir.out" 2> "$dir.err"
}

expect_rejected() {
  local label="$1" message="$2" input="$3"
  shift 3
  if run_entrypoint "$work/$label" "$input" "$@"; then
    fail "$label: entrypoint accepted invalid input"
  fi
  grep -qF -- "$message" "$work/$label.err" || fail "$label: missing error '$message'"
  [[ ! -e "$work/$label/config.sh.args" ]] || fail "$label: config.sh ran"
}

check_token_handling() {
  local dir="$1"
  [[ -f "$dir/config.sh.args" ]] || fail "$dir: config.sh did not run"
  [[ -f "$dir/run.sh.env" ]] || fail "$dir: run.sh did not run"
  # The stubs call env themselves, which proves the shims intercept.
  grep -qx env "$work/wrapper-args" || fail "$dir: wrapper shims were not used"
  if grep -qF -- "$token" "$dir/config.sh.args" "$dir/config.sh.cmdlines" "$dir/run.sh.cmdlines" \
    "$work/wrapper-args"; then
    fail "$dir: token appears in process arguments"
  fi
  if grep -qxF -- --token "$dir/config.sh.args"; then
    fail "$dir: config.sh received --token"
  fi
  grep -qxF -- "ACTIONS_RUNNER_INPUT_TOKEN=$token" "$dir/config.sh.env" \
    || fail "$dir: config.sh did not receive ACTIONS_RUNNER_INPUT_TOKEN"
  if grep -qF -- "$token" "$dir/run.sh.env"; then
    fail "$dir: token leaked into the environment of run.sh"
  fi
}

# Repository scope: no runner group argument.
run_entrypoint "$work/repo" "$token"$'\n' RUNNER_URL=https://github.com/owner/repo \
  || fail "repository registration failed: $(cat "$work/repo.err")"
check_token_handling "$work/repo"
diff <(printf '%s\n' --unattended --ephemeral --url https://github.com/owner/repo \
  --name test-runner --labels proton-pass-nix --work _work) "$work/repo/config.sh.args" \
  || fail "unexpected repository configuration arguments"

# Organization scope with a dedicated group.
run_entrypoint "$work/org" "$token" RUNNER_URL=https://github.com/org \
  'RUNNER_GROUP=CI runners' || fail "organization registration failed: $(cat "$work/org.err")"
check_token_handling "$work/org"
diff <(printf '%s\n' --unattended --ephemeral --url https://github.com/org \
  --runnergroup 'CI runners' --name test-runner --labels proton-pass-nix --work _work) \
  "$work/org/config.sh.args" || fail "unexpected organization configuration arguments"

expect_rejected repo-group 'RUNNER_GROUP requires an organization URL' "$token" \
  RUNNER_URL=https://github.com/owner/repo RUNNER_GROUP=ci
expect_rejected org-no-group 'dedicated organization runner group' "$token" \
  RUNNER_URL=https://github.com/org
expect_rejected org-default-group 'dedicated organization runner group' "$token" \
  RUNNER_URL=https://github.com/org RUNNER_GROUP=Default
expect_rejected org-bad-group 'dedicated organization runner group' "$token" \
  RUNNER_URL=https://github.com/org 'RUNNER_GROUP=-flag'
expect_rejected bad-url 'Set RUNNER_URL' "$token" RUNNER_URL=https://example.com/owner/repo
expect_rejected repo-extra-path 'Set RUNNER_URL' "$token" \
  RUNNER_URL=https://github.com/owner/repo/extra
expect_rejected no-url 'Set RUNNER_URL' "$token"
expect_rejected no-token 'registration token on standard input' '' \
  RUNNER_URL=https://github.com/owner/repo

echo "runner entrypoint tests passed"
