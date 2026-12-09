# Verdict collector for the isolation tests, run as the unit's ExecStopPost
# with full privileges so the confined renderer cannot write the verdict.
#
# The record directory is root-owned and mode 0700, and the renderer runs as a
# dynamic uid or a static unprivileged account, so nothing the renderer can
# reach produces this file. The record is the only source of the unit result,
# the main process exit code and status, and the restart count: a property read
# after the unit is collected resurrects a stub that reports success.
#
# It never writes to standard output or standard error: the unit sends both to
# files the supervisor reads as the frame stream and as the diagnostics.
#
# Usage: ppn-iso-collect RECORD UNIT
#
# No shebang: writeShellApplication supplies the interpreter and the PATH.
record=$1
unit=$2

# Read while the unit is still loaded: ExecStopPost runs before the unit is
# deactivated, so the manager still answers for it.
job=$(systemctl show -p Job --value "$unit" 2> /dev/null) || job=UNKNOWN
nrestarts=$(systemctl show -p NRestarts --value "$unit" 2> /dev/null) || nrestarts=UNKNOWN

{
  printf 'COLLECTOR_UID=%s\n' "$(id -u)"
  printf 'UNIT=%s\n' "$unit"
  printf 'SERVICE_RESULT=%s\n' "${SERVICE_RESULT-<UNSET>}"
  printf 'EXIT_CODE=%s\n' "${EXIT_CODE-<UNSET>}"
  printf 'EXIT_STATUS=%s\n' "${EXIT_STATUS-<UNSET>}"
  printf 'JOB=%s\n' "$job"
  printf 'NRESTARTS=%s\n' "$nrestarts"
} >> "$record"

exit 0
