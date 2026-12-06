# Shared by the deployment app and the native NixOS hook.
with_proton_pat() (
  set -euo pipefail
  local cli=$1 grants=$2 host=$3
  shift 3
  local pat_name pat_id="" nonce
  nonce="$(cat /proc/sys/kernel/random/uuid)"
  pat_name="nixos-$host-$nonce"

  lookup_id() {
    local listing line
    local pattern='^[[:space:]]*-[[:space:]]+\[([^]]+)\]:[[:space:]]+([^[:space:]]+)[[:space:]]+\(expires:'
    listing="$("$cli" pat list --output human </dev/null 2>/dev/null)" || return 1
    while IFS= read -r line; do
      if [[ "$line" =~ $pattern && "${BASH_REMATCH[2]}" == "$pat_name" ]]; then
        pat_id=${BASH_REMATCH[1]}
        return 0
      fi
    done <<< "$listing"
    return 1
  }

  revoke_pat() {
    if [[ -z "$pat_id" ]]; then
      lookup_id || return 1
    fi
    "$cli" pat delete --personal-access-token-id "$pat_id" </dev/null >/dev/null 2>&1 || return 1
    pat_name=
  }

  # Bash calls this function through the EXIT trap.
  # shellcheck disable=SC2329
  cleanup_pat() {
    local status=$?
    if [[ -n "$pat_name" ]] && ! revoke_pat; then
      printf 'Could not confirm revocation of Proton Pass token %s. It expires within one hour.\n' "$pat_name" >&2
      status=1
    fi
    exit "$status"
  }
  trap cleanup_pat EXIT
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM

  # The deployed templates choose these grants, so show them before issuing.
  local grant_lines=()
  mapfile -t grant_lines < "$grants"
  (
    # Quote like the shell, so name boundaries and spaces stay visible. Names
    # printable in the operator's locale are shown as written; anything else
    # is escaped byte by byte, so no control sequence reaches the terminal.
    show() {
      local quote="'\\''"
      if [[ "$1" =~ ^[[:print:]]*$ ]]; then
        printf "'%s'" "${1//\'/$quote}"
      else
        (LC_ALL=C; printf '%q' "$1")
      fi
    }
    printf 'Issuing a one-hour Proton Pass token for host %s with read access to every field of:\n' "$(show "$host")"
    for line in "${grant_lines[@]}"; do
      IFS=$'\t' read -r vault item <<< "$line"
      printf '  vault %s, item %s\n' "$(show "$vault")" "$(show "$item")"
    done
  ) >&2

  if ! issued="$("$cli" pat create --name "$pat_name" --expiration 1h --output human </dev/null 2>/dev/null)"; then
    echo "Could not issue a Proton Pass token. Check that the current session can manage personal access tokens." >&2
    exit 1
  fi
  pat_pattern='^[[:space:]]*PROTON_PASS_PERSONAL_ACCESS_TOKEN=(pst_[^[:space:]]+::[^[:space:]]+)[[:space:]]*$'
  token=
  while IFS= read -r line; do
    if [[ "$line" =~ $pat_pattern ]]; then
      token=${BASH_REMATCH[1]}
    fi
  done <<< "$issued"
  unset issued line BASH_REMATCH
  if [[ -z "$token" ]] || ! lookup_id; then
    echo "Could not read the issued Proton Pass token or its ID" >&2
    exit 1
  fi

  for line in "${grant_lines[@]}"; do
    IFS=$'\t' read -r vault item <<< "$line"
    # The URI allows either a name or an ID for each part.
    granted=0
    for vault_flag in --vault-name --share-id; do
      for item_flag in --item-title --item-id; do
        if "$cli" pat access grant --personal-access-token-id "$pat_id" \
          "$vault_flag" "$vault" "$item_flag" "$item" --role viewer </dev/null >/dev/null 2>&1; then
          granted=1
          break 2
        fi
      done
    done
    if [[ "$granted" == 0 ]]; then
      echo "Could not grant the temporary token read access to a declared Proton Pass item" >&2
      exit 1
    fi
  done

  local result
  result="$("$@" <<< "$token")"
  unset token
  if ! revoke_pat; then
    echo "Installed secrets, but could not revoke the temporary Proton Pass token" >&2
    exit 1
  fi
  printf '%s' "$result"
)
