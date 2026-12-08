# Issuer stand-in for the isolation tests: the second dynamic identity.
#
# The issuer side is a transient unit of its own with DynamicUser=yes, so it
# gets a uid of its own, different from both root and the renderer. It reports
# that identity to the supervisor, which then creates the session directory
# owned by it, because root has to place the canary before the renderer starts.
#
# Usage: ppn-iso-issuer OUT_DIR
#
# No shebang: writeShellApplication supplies the interpreter and the PATH.

out=${1:-}
if [ -z "$out" ]; then
  printf 'ppn-iso-issuer: the output directory is required\n' >&2
  exit 2
fi

printf '%s\n' "$(id -u)" > "$out/issuer-uid"
printf '%s\n' "$(id -g)" > "$out/issuer-gid"
printf '%s\n' "$(id -un)" > "$out/issuer-name"

exit 0
