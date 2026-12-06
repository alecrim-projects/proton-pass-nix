#!/usr/bin/env bash
set -euo pipefail

runner_url=${RUNNER_URL:-}
runner_group=${RUNNER_GROUP:-}
scope_args=()
if [[ "$runner_url" =~ ^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/?$ ]]; then
  if [[ -n "$runner_group" ]]; then
    echo "RUNNER_GROUP requires an organization URL" >&2
    exit 1
  fi
elif [[ "$runner_url" =~ ^https://github\.com/[A-Za-z0-9_.-]+/?$ ]]; then
  if [[ ! "$runner_group" =~ ^[A-Za-z0-9][A-Za-z0-9_.\ -]*$ || "${runner_group,,}" == default ]]; then
    echo "Set RUNNER_GROUP to the name of a dedicated organization runner group" >&2
    exit 1
  fi
  scope_args=(--runnergroup "$runner_group")
else
  echo "Set RUNNER_URL to https://github.com/ORG or https://github.com/OWNER/REPO" >&2
  exit 1
fi

token=
IFS= read -r token || true
if [[ -z "$token" ]]; then
  echo "Supply a GitHub runner registration token on standard input" >&2
  exit 1
fi

if [[ -r /dev/kvm && -w /dev/kvm ]]; then
  export NIX_CONFIG="${NIX_CONFIG:+$NIX_CONFIG$'\n'}extra-system-features = kvm"
fi

# The runner reads and clears ACTIONS_RUNNER_INPUT_TOKEN, which keeps the token
# out of process arguments. A prefix assignment exports it to config.sh only.
ACTIONS_RUNNER_INPUT_TOKEN="$token" ./config.sh --unattended --ephemeral \
  --url "$runner_url" "${scope_args[@]}" \
  --name "${RUNNER_NAME:-proton-pass-nix-$(hostname)}" \
  --labels "${RUNNER_LABELS:-proton-pass-nix}" \
  --work _work </dev/null
unset token

exec ./run.sh </dev/null
