# pass-cli stand-in for the isolation tests.
#
# It records that it was started, who started it, whether it was handed a
# token and a digest of the token value, and it never writes the token itself
# and never writes to standard output: that stream carries the frames the
# supervisor reads.
#
# The argument vector is recorded hex encoded, so a newline inside an argument
# can neither forge a key of this record nor hide a leaked token from a scan of
# the whole file, and the token is recorded as a digest, so the record shows
# which value was handed over without ever holding it.
#
# No shebang: writeShellApplication supplies the interpreter and the PATH.

out=${PPN_ISO_OUT:-}
if [ -z "$out" ]; then
  printf 'ppn-iso-pass-cli: PPN_ISO_OUT is not set\n' >&2
  exit 2
fi

token_state='unset'
token_digest='none'
if [ -n "${PROTON_PASS_PERSONAL_ACCESS_TOKEN:-}" ]; then
  token_state='set'
  token_digest=$(printf '%s' "$PROTON_PASS_PERSONAL_ACCESS_TOKEN" \
    | sha256sum | cut -d ' ' -f 1)
fi

# Each argument is encoded separately, followed by a NUL byte, so argument
# boundaries survive even when an argument contains a space or a newline.
argv_hex=
for arg in "$@"; do
  part=$(printf '%s' "$arg" | od -An -v -tx1 | tr -d ' \n')
  argv_hex=${argv_hex}${part}00
done

{
  printf 'uid=%s\n' "$(id -u)"
  printf 'gid=%s\n' "$(id -g)"
  printf 'token=%s\n' "$token_state"
  printf 'token_sha256=%s\n' "$token_digest"
  printf 'argv_hex=%s\n' "$argv_hex"
} > "$out/pass-cli-started"

exit 0
