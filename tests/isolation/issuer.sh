# Issuer stand-in for the isolation tests: the second dynamic identity.
#
# The issuer side is a transient unit of its own with DynamicUser=yes, so it
# gets a uid of its own, different from both root and the renderer. It reports
# that identity to the supervisor, which then creates the session directory
# owned by it, because root has to place the canary before the renderer starts.
#
# The whole identity is written to one file and renamed into place, so the
# supervisor never reads a half-written identity: a reader that stopped as soon
# as the uid appeared would otherwise be free to read a missing gid or name.
#
# Usage: ppn-iso-issuer OUT_DIR
#
# No shebang: writeShellApplication supplies the interpreter and the PATH.

out=${1:-}
if [ -z "$out" ]; then
  printf 'ppn-iso-issuer: the output directory is required\n' >&2
  exit 2
fi

tmp=$out/issuer-identity.tmp
{
  printf 'uid=%s\n' "$(id -u)"
  printf 'gid=%s\n' "$(id -g)"
  printf 'name=%s\n' "$(id -un)"
} > "$tmp"

mv "$tmp" "$out/issuer-identity"

exit 0
