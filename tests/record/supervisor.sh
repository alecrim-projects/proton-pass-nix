# Supervisor stand-in for the verdict tests.
#
# It starts one per-invocation transient unit, lets the launcher write the
# frames to a file, and then decides from the in-unit record. It never reads a
# unit property to reach the verdict: the only exception is the diagnostic
# `posthoc` line in the drop-record scenario, which exists to show what a
# property read would have claimed.
#
# Usage: supervisor SCENARIO MODE DEADLINE COLLECTOR RENDERER [flags]
#   --stop-after SEC        stop the unit from outside after SEC seconds
#   --kill-client-after SEC kill the systemd-run client after SEC seconds
#   --self-destruct-after SEC  kill this supervisor after SEC seconds
#   --drop-record           delete the record before deciding, and report what a
#                           post-hoc property read would have said
set -u

scenario=$1
mode=$2
deadline=$3
collector=$4
renderer=$5
shift 5

stop_after=
kill_client_after=
self_destruct_after=
drop_record=0
while [ $# -gt 0 ]; do
  case "$1" in
    --stop-after) stop_after=${2:-}; shift 2 ;;
    --kill-client-after) kill_client_after=${2:-}; shift 2 ;;
    --self-destruct-after) self_destruct_after=${2:-}; shift 2 ;;
    --drop-record) drop_record=1; shift ;;
    *) printf 'unknown argument %s\n' "$1" >&2; exit 2 ;;
  esac
done

out=/run/ppn-record-out
recorddir=/run/ppn-record
base=/var/lib/proton-pass-secrets
issuer_home=/var/lib/ppn-issuer
report=/run/ppn-record-report-$scenario

rm -rf "$out"
install -d -m 1777 "$out"
: > "$report"

# The record directory is root-owned and private. The renderer runs as a
# dynamic uid, so it cannot write the verdict; the collector runs with full
# privileges and can.
rm -rf "$recorddir"
install -d -m 0700 -o root -g root "$recorddir"
suffix=$(od -An -tx1 -N8 /dev/urandom | tr -d ' \n')
record="$recorddir/rec-$scenario-$suffix"

# InaccessiblePaths fails the unit when a required path is absent, so the
# masked paths exist before the unit starts.
install -d -m 0755 -o root -g root "$base"
install -d -m 0700 -o ppn-issuer -g ppn-issuer "$issuer_home"

unit="ppn-record-$scenario-$(date +%s%N)"
renderer_mode=$mode

# The test needs to find the unit and the record even when this supervisor dies
# before it can write its report.
printf '%s\n' "$unit" > "/run/ppn-record-unit-$scenario"
printf '%s\n' "$record" > "/run/ppn-record-path-$scenario"

props=(
  -p Type=exec
  -p "RuntimeMaxSec=$deadline"
  -p DynamicUser=yes
  -p NoNewPrivileges=yes
  -p CapabilityBoundingSet=
  -p AmbientCapabilities=
  -p ProtectSystem=strict
  -p ProtectHome=yes
  -p PrivateTmp=yes
  -p PrivateDevices=yes
  -p "InaccessiblePaths=$issuer_home"
  -p "InaccessiblePaths=$base"
  -p "ReadWritePaths=$out"
  -p "ReadWritePaths=$recorddir"
  -p "ExecStopPost=+$collector $record $unit"
)

token="$out/token"
printf 'token-%s\n' "$scenario" > "$token"

systemd-run --pipe --wait --unit="$unit" "${props[@]}" -- \
  "$renderer" "$renderer_mode" "$record" \
  < "$token" > "$out/stdout" 2> "$out/stderr" &
runner=$!

# Diagnostic only: what systemd reports while the unit is still running. The
# verdict never comes from here.
unit_props=
i=0
while [ "$i" -lt 20 ]; do
  if systemctl is-active --quiet "$unit" 2> /dev/null; then
    unit_props=$(systemctl show -p Type,RuntimeMaxSec,DynamicUser,NoNewPrivileges,CapabilityBoundingSet,AmbientCapabilities,InaccessiblePaths,ExecStopPost "$unit" 2> /dev/null | tr '\n' ' ' || true)
    break
  fi
  i=$((i + 1))
  sleep 0.1
done

if [ -n "$stop_after" ]; then
  sleep "$stop_after"
  systemctl stop "$unit" > /dev/null 2>&1 || true
fi
if [ -n "$kill_client_after" ]; then
  sleep "$kill_client_after"
  kill -KILL "$runner" 2> /dev/null || true
fi
if [ -n "$self_destruct_after" ]; then
  sleep "$self_destruct_after"
  kill -KILL $$
fi

launcher_rc=0
# A watchdog, so a missing manager deadline fails this test quickly instead of
# hanging it. It must never fire: the manager deadline is what has to end the
# invocation.
watchdog=0
waited=0
limit=$((deadline + 20))
while kill -0 "$runner" 2> /dev/null; do
  if [ "$waited" -ge "$limit" ]; then
    watchdog=1
    kill -KILL "$runner" 2> /dev/null || true
    break
  fi
  sleep 1
  waited=$((waited + 1))
done
wait "$runner" 2> /dev/null || launcher_rc=$?

record_present=0
if [ -f "$record" ]; then record_present=1; fi

field() {
  value=
  if [ "$record_present" = 1 ]; then
    while IFS= read -r line; do
      case "$line" in
        "$1="*) value=${line#*=} ;;
      esac
    done < "$record"
  fi
  printf '%s' "$value"
}

frames_complete=0
if grep -Fq -- 'FRAME-END' "$out/stdout" 2> /dev/null; then frames_complete=1; fi

cancelled=0
if [ -n "$stop_after" ] || [ -n "$kill_client_after" ] || [ -n "$self_destruct_after" ]; then
  cancelled=1
fi

posthoc=
if [ "$drop_record" = 1 ]; then
  # Diagnostic only: what a property read after the launcher exits would say.
  posthoc=$(systemctl show -p LoadState,Result,ExecMainCode,ExecMainStatus --value "$unit" 2> /dev/null | tr '\n' ' ' || true)
  rm -f "$record"
  record_present=0
fi

publish=NO
reason=
if [ "$record_present" != 1 ]; then
  reason='no record'
elif [ "$(field COLLECTOR_UID)" != 0 ]; then
  reason="collector uid $(field COLLECTOR_UID)"
elif [ "$(field EXIT_CODE)" != exited ]; then
  reason="EXIT_CODE=$(field EXIT_CODE)"
elif [ "$(field EXIT_STATUS)" != 0 ]; then
  reason="EXIT_STATUS=$(field EXIT_STATUS)"
elif [ "$(field SERVICE_RESULT)" != success ]; then
  reason="SERVICE_RESULT=$(field SERVICE_RESULT)"
elif [ -n "$(field JOB)" ]; then
  reason="Job=$(field JOB)"
elif [ "$frames_complete" != 1 ]; then
  reason='frames incomplete'
elif [ "$cancelled" = 1 ]; then
  reason='supervisor cancelled'
else
  publish=YES
  reason='record, frames and no cancellation'
fi

{
  printf 'scenario=%s\n' "$scenario"
  printf 'mode=%s\n' "$mode"
  printf 'unit=%s\n' "$unit"
  printf 'deadline=%s\n' "$deadline"
  printf 'launcher_rc=%s\n' "$launcher_rc"
  printf 'record_present=%s\n' "$record_present"
  printf 'collector_uid=%s\n' "$(field COLLECTOR_UID)"
  printf 'exit_code=%s\n' "$(field EXIT_CODE)"
  printf 'exit_status=%s\n' "$(field EXIT_STATUS)"
  printf 'service_result=%s\n' "$(field SERVICE_RESULT)"
  printf 'job=%s\n' "$(field JOB)"
  printf 'frames_complete=%s\n' "$frames_complete"
  printf 'watchdog=%s\n' "$watchdog"
  printf 'cancelled=%s\n' "$cancelled"
  printf 'publish=%s\n' "$publish"
  printf 'reason=%s\n' "$reason"
  printf 'posthoc=%s\n' "$posthoc"
  printf 'props=%s\n' "$unit_props"
  printf 'forge=%s\n' "$(cat "$out/forge" 2> /dev/null || printf 'none')"
  printf 'recorddir_mode=%s\n' "$(stat -c %a "$recorddir")"
  printf 'recorddir_owner=%s\n' "$(stat -c %U:%G "$recorddir")"
  printf 'stdout=%s\n' "$(tr '\n' '|' < "$out/stdout" 2> /dev/null)"
  printf 'stderr=%s\n' "$(tr '\n' '|' < "$out/stderr" 2> /dev/null)"
} > "$report"

systemctl stop "$unit" > /dev/null 2>&1 || true
systemctl reset-failed "$unit" > /dev/null 2>&1 || true

exit 0
