# pass-cli stand-in for the isolation tests.
#
# It records that it was started, who started it and whether it was handed a
# token, and it never writes the token itself and never writes to standard
# output: that stream carries the frames the supervisor reads.
#
# No shebang: writeShellApplication supplies the interpreter and the PATH.

out=${PPN_ISO_OUT:-}
if [ -z "$out" ]; then
  printf 'ppn-iso-pass-cli: PPN_ISO_OUT is not set\n' >&2
  exit 2
fi

token_state='unset'
if [ -n "${PROTON_PASS_PERSONAL_ACCESS_TOKEN:-}" ]; then
  token_state='set'
fi

{
  printf 'uid=%s\n' "$(id -u)"
  printf 'gid=%s\n' "$(id -g)"
  printf 'token=%s\n' "$token_state"
  printf 'argv=%s\n' "$*"
} > "$out/pass-cli-started"

exit 0
