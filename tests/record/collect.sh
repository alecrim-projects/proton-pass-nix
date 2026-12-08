# Verdict collector, run as the unit's ExecStopPost with full privileges so the
# renderer cannot write the verdict. It never writes to stdout: that stream
# carries the frames the supervisor reads.
record=$1
unit=$2

job=$(systemctl show -p Job --value "$unit" 2> /dev/null) || job=UNKNOWN

{
  printf 'COLLECTOR_UID=%s\n' "$(id -u)"
  printf 'EXIT_CODE=%s\n' "${EXIT_CODE-<UNSET>}"
  printf 'EXIT_STATUS=%s\n' "${EXIT_STATUS-<UNSET>}"
  printf 'SERVICE_RESULT=%s\n' "${SERVICE_RESULT-<UNSET>}"
  printf 'JOB=%s\n' "$job"
} >> "$record"

exit 0
