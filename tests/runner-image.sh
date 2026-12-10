#!/usr/bin/env bash
# The runner image test.
#
# It builds the image from the repository root, the way the Dockerfile now
# expects, and then runs the real entrypoint with dummy config.sh and run.sh
# mounted at their real paths. The entrypoint, the non-root user and the
# working directory are left alone: nothing registers with GitHub and no real
# token is used, because the stubs record what the entrypoint handed them.
#
# Only fixed-string tools are used here; the no-regex lint scans this file too.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
image="proton-pass-nix-runner-test-$$"
token="AAAA-registration-token-$$"
records=/tmp/records
newline=$'\n'

cleanup() {
  rm -rf -- "$work"
  docker image rm --force "$image" > /dev/null 2>&1 || true
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

command -v docker > /dev/null 2>&1 || fail "docker is required for the runner image test"
docker info > /dev/null 2>&1 || fail "the docker daemon is not usable"

docker build --file "$root/runner/Dockerfile" --tag "$image" "$root"

# The stub records its arguments, its environment, its standard input, its
# process ids and every readable command line in the container, so a token in
# any argument vector is visible.
cat > "$work/stub" <<'STUB'
#!/bin/sh
set -eu
name=$(basename "$0")
out=/tmp/records
printf '%s\n' "$@" > "$out/$name.args"
env > "$out/$name.env"
if [ -n "${NIX_CONFIG+set}" ]; then
  printf '%s' "$NIX_CONFIG" > "$out/$name.nix-config"
else
  printf 'unset' > "$out/$name.nix-config"
fi
readlink /proc/self/fd/0 > "$out/$name.stdin" || true
printf '%s\n' "$$" > "$out/$name.pid"
printf '%s\n' "${PPID:-0}" > "$out/$name.ppid"
id -u > "$out/$name.uid"
hostname > "$out/$name.hostname"
cat /proc/[0-9]*/cmdline 2>/dev/null | tr '\0' '\n' > "$out/$name.cmdlines" || true
if [ "${STUB_SMOKE:-0}" = 1 ]; then
  # The exit status is recorded, and standard output is kept apart from
  # standard error: a missing listener or a shared-library failure must not
  # pass for a version line.
  if ./bin/Runner.Listener --version > "$out/$name.listener" 2> "$out/$name.listener.err"; then
    printf 'ok' > "$out/$name.listener-status"
  else
    printf 'failed' > "$out/$name.listener-status"
  fi
  nix --version > "$out/$name.nix" 2>&1 || true
  if nix build --impure --no-link --expr 'derivation {
    name = "runner-smoke";
    system = builtins.currentSystem;
    builder = "/bin/bash";
    args = [ "-c" "printf ok > $out" ];
  }' > "$out/$name.nix-build" 2>&1; then
    printf 'ok' > "$out/$name.nix-build-status"
  else
    printf 'failed' > "$out/$name.nix-build-status"
  fi
fi
if [ "$name" = config.sh ] && [ "${STUB_FAIL:-0}" = 1 ]; then
  exit 3
fi
if [ "$name" = run.sh ]; then
  exit "${RUN_EXIT:-0}"
fi
exit 0
STUB
chmod 0755 "$work/stub"

# Run the real entrypoint with the stubs mounted in place. Everything after the
# input is handed to docker run.
run_case() {
  local name="$1" input="$2"
  shift 2
  local dir="$work/$name"
  mkdir -p "$dir"
  chmod 0777 "$dir"
  local status=0
  printf '%s' "$input" | docker run --rm --interactive \
    --volume "$work/stub:/opt/actions-runner/config.sh:ro" \
    --volume "$work/stub:/opt/actions-runner/run.sh:ro" \
    --volume "$dir:$records" \
    "$@" "$image" > "$work/$name.out" 2> "$work/$name.err" || status=$?
  printf '%s\n' "$status" > "$work/$name.status"
}

expect_status() {
  local name="$1" expected="$2" actual
  actual=$(cat "$work/$name.status")
  [ "$actual" = "$expected" ] || fail "$name: exit status $actual, expected $expected"
}

expect_args() {
  local name="$1"
  shift
  printf '%s\n' "$@" > "$work/$name.expected-args"
  diff "$work/$name.expected-args" "$work/$name/config.sh.args" > "$work/$name.args.diff" 2>&1 \
    || fail "$name: unexpected configuration arguments: $(cat "$work/$name.args.diff")"
}

# The default runner name is built from the host name of the container the
# entrypoint ran in, and every container has its own.
default_name() {
  printf 'proton-pass-nix-%s' "$(cat "$work/$1/config.sh.hostname")"
}

expect_nix_config() {
  local name="$1" expected="$2"
  printf '%s' "$expected" > "$work/$name.expected-nix-config"
  diff "$work/$name.expected-nix-config" "$work/$name/config.sh.nix-config" \
    > "$work/$name.nix-config.diff" 2>&1 \
    || fail "$name: unexpected NIX_CONFIG for config.sh: $(cat "$work/$name.nix-config.diff")"
  diff "$work/$name.expected-nix-config" "$work/$name/run.sh.nix-config" \
    > "$work/$name.run-nix-config.diff" 2>&1 \
    || fail "$name: unexpected NIX_CONFIG for run.sh: $(cat "$work/$name.run-nix-config.diff")"
}

expect_token_handling() {
  local name="$1"
  [ -f "$work/$name/config.sh.args" ] || fail "$name: config.sh did not run"
  [ -f "$work/$name/run.sh.env" ] || fail "$name: run.sh did not run"
  grep -Fxq -- "ACTIONS_RUNNER_INPUT_TOKEN=$token" "$work/$name/config.sh.env" \
    || fail "$name: config.sh did not receive the token in its environment"
  if grep -Fq -- "$token" "$work/$name/config.sh.args" "$work/$name/config.sh.cmdlines" \
    "$work/$name/run.sh.args" "$work/$name/run.sh.cmdlines" \
    "$work/$name.out" "$work/$name.err"; then
    fail "$name: the token appears in an argument vector or in a diagnostic"
  fi
  if grep -Fq -- "$token" "$work/$name/run.sh.env"; then
    fail "$name: the token leaked into the environment of the run step"
  fi
}

expect_children() {
  local name="$1" child
  for child in config.sh run.sh; do
    [ "$(cat "$work/$name/$child.stdin")" = /dev/null ] \
      || fail "$name: $child did not get null standard input"
  done
  [ "$(cat "$work/$name/config.sh.uid")" != 0 ] || fail "$name: the entrypoint ran as root"
  # The run step has to be the entrypoint process itself, not a child of it.
  [ "$(cat "$work/$name/run.sh.pid")" = "$(cat "$work/$name/config.sh.ppid")" ] \
    || fail "$name: the run step did not replace the entrypoint process"
  [ "$(cat "$work/$name/run.sh.ppid")" != "$(cat "$work/$name/config.sh.ppid")" ] \
    || fail "$name: the run step was started as a child of the entrypoint"
}

# The checks every refusal has to satisfy, whatever put the input on standard
# input.
expect_refused() {
  local name="$1" message="$2"
  [ "$(cat "$work/$name.status")" != 0 ] || fail "$name: the entrypoint accepted the input"
  grep -Fq -- "$message" "$work/$name.err" || fail "$name: missing diagnostic '$message'"
  [ ! -e "$work/$name/config.sh.args" ] || fail "$name: config.sh ran"
  [ ! -e "$work/$name/run.sh.args" ] || fail "$name: run.sh ran"
  if grep -Fq -- "$token" "$work/$name.out" "$work/$name.err"; then
    fail "$name: the token appears in a diagnostic"
  fi
}

expect_rejected() {
  local name="$1" message="$2" input="$3"
  shift 3
  run_case "$name" "$input" "$@"
  expect_refused "$name" "$message"
}

# The same run, with a token line that carries a NUL byte. A shell variable
# cannot hold one, and neither can an argument, so the line is piped straight
# into the container: docker run --interactive hands standard input over
# untouched, which is why the entrypoint itself has to refuse the line.
nul_token_case() {
  local name="$1"
  shift
  local dir="$work/$name"
  mkdir -p "$dir"
  chmod 0777 "$dir"
  local status=0
  printf 'AAAA\0token\n' | docker run --rm --interactive \
    --volume "$work/stub:/opt/actions-runner/config.sh:ro" \
    --volume "$work/stub:/opt/actions-runner/run.sh:ro" \
    --volume "$dir:$records" \
    "$@" "$image" > "$work/$name.out" 2> "$work/$name.err" || status=$?
  printf '%s\n' "$status" > "$work/$name.status"
}

# The same run, with standard input left open on a FIFO that never carries a
# token line. A refusal of the environment has to happen before the entrypoint
# reads anything: an entrypoint that waited for a token first would stay here
# until the holder of the pipe goes away, which is longer than the bound the
# caller asserts allows.
open_stdin_refusal_case() {
  local name="$1"
  shift
  local dir="$work/$name"
  mkdir -p "$dir"
  chmod 0777 "$dir"
  mkfifo "$work/$name.fifo"
  (
    # Nothing is ever written: the stream stays open and empty.
    exec 3> "$work/$name.fifo"
    exec sleep 45
  ) &
  local holder=$!
  local status=0
  local start=$SECONDS
  docker run --rm --interactive \
    --volume "$work/stub:/opt/actions-runner/config.sh:ro" \
    --volume "$work/stub:/opt/actions-runner/run.sh:ro" \
    --volume "$dir:$records" \
    "$@" "$image" < "$work/$name.fifo" > "$work/$name.out" 2> "$work/$name.err" \
    || status=$?
  local elapsed=$((SECONDS - start))
  kill "$holder" > /dev/null 2>&1 || true
  wait "$holder" > /dev/null 2>&1 || true
  printf '%s\n' "$status" > "$work/$name.status"
  printf '%s\n' "$elapsed" > "$work/$name.elapsed"
}

# Repository scope: no runner group argument, default name and labels.
run_case repo "$token$newline" -e RUNNER_URL=https://github.com/owner/repo
expect_status repo 0
expect_token_handling repo
expect_children repo
expect_args repo --unattended --ephemeral --url https://github.com/owner/repo \
  --name "$(default_name repo)" --labels proton-pass-nix --work _work
if grep -Fq -- --runnergroup "$work/repo/config.sh.args"; then
  fail "repo: a repository registration must not name a runner group"
fi
expect_nix_config repo unset

# The same registration with a trailing slash.
run_case repo-slash "$token$newline" -e RUNNER_URL=https://github.com/owner/repo/
expect_status repo-slash 0
expect_token_handling repo-slash
expect_children repo-slash
expect_args repo-slash --unattended --ephemeral --url https://github.com/owner/repo/ \
  --name "$(default_name repo-slash)" --labels proton-pass-nix --work _work

# A name and labels of their own.
run_case repo-named "$token$newline" -e RUNNER_URL=https://github.com/owner/repo \
  -e RUNNER_NAME=test-runner -e RUNNER_LABELS=custom,labels
expect_status repo-named 0
expect_token_handling repo-named
expect_args repo-named --unattended --ephemeral --url https://github.com/owner/repo \
  --name test-runner --labels custom,labels --work _work

# An empty name or label variable counts as unset.
run_case repo-empty "$token$newline" -e RUNNER_URL=https://github.com/owner/repo \
  -e RUNNER_NAME= -e RUNNER_LABELS=
expect_status repo-empty 0
expect_token_handling repo-empty
expect_args repo-empty --unattended --ephemeral --url https://github.com/owner/repo \
  --name "$(default_name repo-empty)" --labels proton-pass-nix --work _work

# A token without a final newline.
run_case repo-no-newline "$token" -e RUNNER_URL=https://github.com/owner/repo
expect_status repo-no-newline 0
expect_token_handling repo-no-newline
expect_children repo-no-newline

# Exactly one token is read: the rest of the stream is never looked at.
run_case repo-more-input "$token$newline""second line$newline" \
  -e RUNNER_URL=https://github.com/owner/repo
expect_status repo-more-input 0
expect_token_handling repo-more-input
expect_children repo-more-input

# A token variable the container already carried is replaced for the
# configuration step and removed from the run step altogether.
run_case stale-token "$token$newline" -e RUNNER_URL=https://github.com/owner/repo \
  -e ACTIONS_RUNNER_INPUT_TOKEN=stale
expect_status stale-token 0
expect_token_handling stale-token
expect_children stale-token
if grep -Fq -- "ACTIONS_RUNNER_INPUT_TOKEN=" "$work/stale-token/run.sh.env"; then
  fail "stale-token: the token variable reached the environment of the run step"
fi

# The newline ends the token: the entrypoint must not wait for the end of the
# stream, so the container has to finish while standard input stays open.
mkdir -p "$work/open-stdin"
chmod 0777 "$work/open-stdin"
mkfifo "$work/open-stdin.fifo"
(
  exec 3> "$work/open-stdin.fifo"
  printf '%s\n' "$token" >&3
  # The subshell becomes the sleep itself, so killing the holder cannot leave
  # the sleep behind holding the pipe open.
  exec sleep 45
) &
holder=$!
start=$SECONDS
open_status=0
docker run --rm --interactive \
  --volume "$work/stub:/opt/actions-runner/config.sh:ro" \
  --volume "$work/stub:/opt/actions-runner/run.sh:ro" \
  --volume "$work/open-stdin:/tmp/records" \
  -e RUNNER_URL=https://github.com/owner/repo \
  "$image" < "$work/open-stdin.fifo" > "$work/open-stdin.out" 2> "$work/open-stdin.err" \
  || open_status=$?
open_elapsed=$((SECONDS - start))
kill "$holder" > /dev/null 2>&1 || true
wait "$holder" > /dev/null 2>&1 || true
printf '%s\n' "$open_status" > "$work/open-stdin.status"
expect_status open-stdin 0
expect_token_handling open-stdin
expect_children open-stdin
[ "$open_elapsed" -lt 30 ] \
  || fail "open-stdin: the entrypoint waited for the end of standard input ($open_elapsed s)"

# Organization scope with a dedicated group.
run_case org "$token$newline" -e RUNNER_URL=https://github.com/org -e 'RUNNER_GROUP=CI runners'
expect_status org 0
expect_token_handling org
expect_children org
expect_args org --unattended --ephemeral --url https://github.com/org \
  --runnergroup 'CI runners' --name "$(default_name org)" \
  --labels proton-pass-nix --work _work

run_case org-slash "$token$newline" -e RUNNER_URL=https://github.com/org/ -e RUNNER_GROUP=ci-1
expect_status org-slash 0
expect_token_handling org-slash
expect_args org-slash --unattended --ephemeral --url https://github.com/org/ \
  --runnergroup ci-1 --name "$(default_name org-slash)" \
  --labels proton-pass-nix --work _work

# The KVM feature follows the accessibility of /dev/kvm, and an existing
# NIX_CONFIG is preserved either way.
printf 'kvm' > "$work/kvm"
chmod 0666 "$work/kvm"
run_case kvm-usable "$token$newline" -e RUNNER_URL=https://github.com/owner/repo \
  -e 'NIX_CONFIG=sandbox = false' --volume "$work/kvm:/dev/kvm"
expect_status kvm-usable 0
expect_token_handling kvm-usable
expect_nix_config kvm-usable "sandbox = false${newline}extra-system-features = kvm"

run_case kvm-usable-unset "$token$newline" -e RUNNER_URL=https://github.com/owner/repo \
  --volume "$work/kvm:/dev/kvm"
expect_status kvm-usable-unset 0
expect_nix_config kvm-usable-unset 'extra-system-features = kvm'

chmod 0444 "$work/kvm"
run_case kvm-read-only "$token$newline" -e RUNNER_URL=https://github.com/owner/repo \
  -e 'NIX_CONFIG=sandbox = false' --volume "$work/kvm:/dev/kvm"
expect_status kvm-read-only 0
expect_nix_config kvm-read-only 'sandbox = false'

chmod 0000 "$work/kvm"
run_case kvm-unreadable "$token$newline" -e RUNNER_URL=https://github.com/owner/repo \
  -e 'NIX_CONFIG=sandbox = false' --volume "$work/kvm:/dev/kvm"
expect_status kvm-unreadable 0
expect_nix_config kvm-unreadable 'sandbox = false'

run_case kvm-absent "$token$newline" -e RUNNER_URL=https://github.com/owner/repo \
  -e 'NIX_CONFIG=sandbox = false'
expect_status kvm-absent 0
expect_nix_config kvm-absent 'sandbox = false'

# A failed configuration must not start the runner.
run_case config-fails "$token$newline" -e RUNNER_URL=https://github.com/owner/repo -e STUB_FAIL=1
expect_status config-fails 3
[ ! -e "$work/config-fails/run.sh.args" ] || fail "config-fails: run.sh ran after a failed configuration"
if grep -Fq -- "$token" "$work/config-fails.out" "$work/config-fails.err"; then
  fail "config-fails: the token appears in a diagnostic"
fi

# The exit status of the run step is the exit status of the container.
run_case run-status "$token$newline" -e RUNNER_URL=https://github.com/owner/repo -e RUN_EXIT=42
expect_status run-status 42
expect_children run-status

# The image still carries a working runner and a working Nix, as the non-root
# user.
run_case smoke "$token$newline" -e RUNNER_URL=https://github.com/owner/repo -e STUB_SMOKE=1
expect_status smoke 0
expect_children smoke
[ "$(cat "$work/smoke/config.sh.listener-status")" = ok ] \
  || fail "smoke: the runner listener did not report its version: $(cat "$work/smoke/config.sh.listener.err")"
[ -s "$work/smoke/config.sh.listener" ] \
  || fail "smoke: the runner listener printed nothing on standard output"
grep -Fq -- "nix (Nix)" "$work/smoke/config.sh.nix" || fail "smoke: nix is missing"
[ "$(cat "$work/smoke/config.sh.nix-build-status")" = ok ] \
  || fail "smoke: a nix build failed: $(cat "$work/smoke/config.sh.nix-build")"

# Refusals.
expect_rejected repo-group 'RUNNER_GROUP requires an organization URL' "$token$newline" \
  -e RUNNER_URL=https://github.com/owner/repo -e RUNNER_GROUP=ci
expect_rejected org-no-group 'dedicated organization runner group' "$token$newline" \
  -e RUNNER_URL=https://github.com/org
expect_rejected org-default-group 'dedicated organization runner group' "$token$newline" \
  -e RUNNER_URL=https://github.com/org -e RUNNER_GROUP=Default
expect_rejected org-default-lower 'dedicated organization runner group' "$token$newline" \
  -e RUNNER_URL=https://github.com/org -e RUNNER_GROUP=default
expect_rejected org-bad-group 'dedicated organization runner group' "$token$newline" \
  -e RUNNER_URL=https://github.com/org -e RUNNER_GROUP=-flag
expect_rejected bad-url 'Set RUNNER_URL' "$token$newline" \
  -e RUNNER_URL=https://example.com/owner/repo
expect_rejected repo-extra-path 'Set RUNNER_URL' "$token$newline" \
  -e RUNNER_URL=https://github.com/owner/repo/extra
expect_rejected no-url 'Set RUNNER_URL' "$token$newline"
expect_rejected no-token 'registration token on standard input' '' \
  -e RUNNER_URL=https://github.com/owner/repo
expect_rejected blank-token 'registration token on standard input' "$newline" \
  -e RUNNER_URL=https://github.com/owner/repo

# A token line that carries a NUL byte is refused by the entrypoint itself: the
# bytes reach it through standard input, so the refusal is reachable here.
nul_token_case nul-token -e RUNNER_URL=https://github.com/owner/repo
expect_status nul-token 1
expect_refused nul-token 'registration token on standard input'

# A name or a label the configuration step must not be given is refused, and
# the configuration step never runs.
expect_rejected name-dash 'Set RUNNER_NAME to visible text that is not an option' \
  "$token$newline" -e RUNNER_URL=https://github.com/owner/repo -e RUNNER_NAME=--help
expect_rejected name-control 'Set RUNNER_NAME to visible text that is not an option' \
  "$token$newline" -e RUNNER_URL=https://github.com/owner/repo \
  -e "$(printf 'RUNNER_NAME=run\tner')"
expect_rejected labels-blank 'Set RUNNER_LABELS to visible text that is not an option' \
  "$token$newline" -e RUNNER_URL=https://github.com/owner/repo -e 'RUNNER_LABELS=   '
expect_rejected labels-format 'Set RUNNER_LABELS to visible text that is not an option' \
  "$token$newline" -e RUNNER_URL=https://github.com/owner/repo \
  -e "$(printf 'RUNNER_LABELS=ci\342\200\213')"

# The same refusals happen before the registration token is read: standard
# input stays open and empty here, so an entrypoint that read a token first
# would wait for a line that never comes.
open_stdin_refusal_case name-dash-open -e RUNNER_URL=https://github.com/owner/repo \
  -e RUNNER_NAME=--help
expect_status name-dash-open 1
expect_refused name-dash-open 'Set RUNNER_NAME to visible text that is not an option'
[ "$(cat "$work/name-dash-open.elapsed")" -lt 30 ] \
  || fail "name-dash-open: the entrypoint waited for a token line before refusing"

open_stdin_refusal_case labels-blank-open -e RUNNER_URL=https://github.com/owner/repo \
  -e 'RUNNER_LABELS=   '
expect_status labels-blank-open 1
expect_refused labels-blank-open 'Set RUNNER_LABELS to visible text that is not an option'
[ "$(cat "$work/labels-blank-open.elapsed")" -lt 30 ] \
  || fail "labels-blank-open: the entrypoint waited for a token line before refusing"

echo "runner image tests passed"
