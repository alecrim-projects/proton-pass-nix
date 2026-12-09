# Supervisor for the isolation tests.
#
# It builds the world one scenario needs, starts exactly one per-invocation
# transient unit, and decides from evidence the confined renderer cannot
# forge: the record the unit's ExecStopPost collector wrote into a root-owned
# 0700 directory, the frame stream systemd wrote, the pass-cli record, the
# published artefact in a directory the renderer cannot write, and the offset
# of the token's file descriptor.
#
# It never reads a unit property to reach a verdict. A transient unit that
# succeeded is collected as soon as it is inactive, so a property read after
# the run resurrects a stub that reports Result=success and NRestarts=0: the
# verdict comes from the record the collector writes while the unit is still
# loaded. The property reads that remain are labelled diagnostics and feed no
# decision.
#
# Usage: ppn-iso-supervisor SCENARIO VARIANT RENDERER PASSCLI ISSUER COLLECTOR
#
#   VARIANT is one of
#     full        masks on, world-readable canaries, nothing created later
#     nomasks     every mask dropped, everything else unchanged
#     nomount     no mount sandboxing at all, identity only
#     dac         masks dropped and every path mode 0700, so the canary test
#                 is vacuous and only the mount evidence can refuse
#     setpriv     no unit at all: the check runs under setpriv with the
#                 identity the unit would give, in the host mount namespace
#     absent      one required path does not exist, so the unit must fail
#                 closed before the renderer runs
#     concurrent  a canary is created while the renderer is alive
#     nested      a nested path is created while the renderer is alive
#     recreate    a masked path is deleted and recreated while it is alive
#
# No shebang: writeShellApplication supplies the interpreter and the PATH.
set +e
set -u

scenario=$1
variant=$2
renderer=$3
pass_cli=$4
issuer=$5
collector=$6

out=/run/ppn-iso-out
token_dir=/run/ppn-iso-token
publish_dir=/run/ppn-iso-published
recorddir=/run/ppn-iso-record
base=/var/lib/proton-pass-secrets
issuer_home=/var/lib/proton-pass-issuer
session=$issuer_home/session
report=/run/ppn-iso-report-$scenario
renderer_report=$out/renderer-report
token=$token_dir/token
go=$out/go

canary_issuer=$session/canary
canary_base=$base/canary
canary_late=$base/late-canary
canary_nested=$base/sets/abc/canary

emit() {
  printf '%s=%s\n' "$1" "$2" >> "$report"
}

field() { # file key
  value=
  if [ -f "$1" ]; then
    while IFS= read -r line; do
      case "$line" in
        "$2="*) value=${line#*=} ;;
      esac
    done < "$1"
  fi
  printf '%s' "$value"
}

# ---- a clean world -----------------------------------------------------
systemctl stop 'ppn-iso-render-*' > /dev/null 2>&1
systemctl stop 'ppn-iso-issuer-*' > /dev/null 2>&1
systemctl reset-failed 'ppn-iso-render-*' > /dev/null 2>&1
systemctl reset-failed 'ppn-iso-issuer-*' > /dev/null 2>&1

rm -rf "$out" "$token_dir" "$publish_dir" "$recorddir" "$base" "$issuer_home"
install -d -m 1777 "$out"
install -d -m 0700 -o root -g root "$token_dir"
install -d -m 0755 -o root -g root "$publish_dir"
: > "$report"

emit scenario "$scenario"
emit variant "$variant"

# The record directory is root-owned and private. The renderer runs as a
# dynamic uid or a static unprivileged account, so it cannot write the
# verdict; the collector runs with full privileges and can.
install -d -m 0700 -o root -g root "$recorddir"
suffix=$(od -An -tx1 -N8 /dev/urandom | tr -d ' \n')
record=$recorddir/rec-$scenario-$suffix
printf '%s\n' "$record" > "/run/ppn-iso-record-path-$scenario"
emit record "$record"
emit recorddir_mode "$(stat -c %a "$recorddir")"
emit recorddir_owner "$(stat -c %U:%G "$recorddir")"

dir_mode=0755
canary_mode=0644
if [ "$variant" = dac ]; then
  dir_mode=0700
fi

host_ns=$(readlink /proc/self/ns/mnt)
emit host_ns "$host_ns"

# The file system type of the most specific mount covering a path in this, the
# supervisor's own namespace: the baseline the renderer's mount evidence has to
# differ from, so a tmpfs root could never make that evidence vacuous.
host_cover_fstype=
host_cover() { # path
  target=$1
  host_cover_fstype=
  best=-1
  while IFS= read -r line; do
    rest=$line
    rest=${rest#* }
    rest=${rest#* }
    rest=${rest#* }
    rest=${rest#* }
    mp=${rest%% *}
    rest=${rest#* }
    case "$mp" in
      /) match=1 ;;
      *)
        case "$target" in
          "$mp" | "$mp"/*) match=1 ;;
          *) match=0 ;;
        esac
        ;;
    esac
    if [ "$match" = 1 ]; then
      len=${#mp}
      if [ "$len" -ge "$best" ]; then
        best=$len
        after=${rest#* - }
        host_cover_fstype=${after%% *}
      fi
    fi
  done < /proc/self/mountinfo
}

host_cover "$session"
emit host_session_fstype "${host_cover_fstype:-none}"
host_cover "$base"
emit host_base_fstype "${host_cover_fstype:-none}"

probe_uid=$(id -u ppn-iso-probe)
probe_gid=$(id -g ppn-iso-probe)
emit probe_uid "$probe_uid"
emit probe_gid "$probe_gid"

# The static account the "no mount sandboxing at all" scenario runs as, because
# DynamicUser=yes always brings a mount namespace with it.
identity_user=ppn-iso-identity
identity_uid=$(id -u "$identity_user")
identity_gid=$(id -g "$identity_user")
emit identity_user "$identity_user"
emit identity_uid "$identity_uid"
emit identity_gid "$identity_gid"

# ---- the issuer identity: a second dynamic unit -------------------------
nonce=$(date +%s%N)
issuer_unit=ppn-iso-issuer-$scenario-$nonce
emit issuer_unit "$issuer_unit"

systemd-run --unit="$issuer_unit" \
  -p Type=exec \
  -p DynamicUser=yes \
  -p NoNewPrivileges=yes \
  -p RemainAfterExit=yes \
  -p "ReadWritePaths=$out" \
  -- "$issuer" "$out" > "$out/issuer-launcher" 2>&1

issuer_wait=ok
i=0
while [ ! -s "$out/issuer-identity" ]; do
  i=$((i + 1))
  if [ "$i" -gt 200 ]; then
    issuer_wait=timeout
    break
  fi
  sleep 0.1
done
emit issuer_wait "$issuer_wait"

# The issuer writes the whole identity to one file and renames it into place,
# so a non-empty file is a complete identity.
issuer_uid=$(field "$out/issuer-identity" uid)
issuer_gid=$(field "$out/issuer-identity" gid)
issuer_name=$(field "$out/issuer-identity" name)
emit issuer_uid "${issuer_uid:-unknown}"
emit issuer_gid "${issuer_gid:-unknown}"
emit issuer_name "${issuer_name:-unknown}"

# ---- the paths the renderer has to see masked ---------------------------
install -d -m "$dir_mode" -o root -g root "$issuer_home"
install -d -m "$dir_mode" -o "$issuer_uid" -g "$issuer_gid" "$session"
if [ "$variant" != absent ]; then
  install -d -m "$dir_mode" -o root -g root "$base"
fi

printf 'canary-%s-issuer\n' "$scenario" > "$canary_issuer"
chmod "$canary_mode" "$canary_issuer"
base_canary_created=0
if [ "$variant" != absent ]; then
  printf 'canary-%s-base\n' "$scenario" > "$canary_base"
  chmod "$canary_mode" "$canary_base"
  base_canary_created=1
fi

emit base "$base"
emit issuer_home "$issuer_home"
emit session "$session"
emit dir_mode "$dir_mode"
emit canary_mode "$canary_mode"
emit session_owner_uid_gid "$(stat -c %u:%g "$session" 2> /dev/null)"
emit session_mode "$(stat -c %a "$session" 2> /dev/null)"
emit canary_file_mode "$(stat -c %a "$canary_issuer" 2> /dev/null)"

# A canary is only evidence of masking when it is readable without masking, so
# root and an ordinary unprivileged user have to read it first.
canary_root_reads=0
canary_probe_reads=0
proof() { # path -> sets canary_root_reads and canary_probe_reads
  canary_root_reads=0
  canary_probe_reads=0
  if head -c 64 "$1" > /dev/null 2>&1; then
    canary_root_reads=1
  fi
  if setpriv --reuid="$probe_uid" --regid="$probe_gid" --clear-groups -- \
    head -c 64 "$1" > /dev/null 2>&1; then
    canary_probe_reads=1
  fi
}

proof "$canary_issuer"
emit issuer_canary_root "$canary_root_reads"
emit issuer_canary_probe "$canary_probe_reads"
if [ "$base_canary_created" = 1 ]; then
  proof "$canary_base"
  emit base_canary_root "$canary_root_reads"
  emit base_canary_probe "$canary_probe_reads"
else
  emit base_canary_root 'n/a'
  emit base_canary_probe 'n/a'
fi

# ---- the token ----------------------------------------------------------
token_value=token-$scenario
printf '%s\n' "$token_value" > "$token"
chmod 0600 "$token"
emit token "$token"

# ---- what the renderer is asked to verify -------------------------------
canaries=("$canary_issuer")
if [ "$base_canary_created" = 1 ]; then
  canaries+=("$canary_base")
fi
if [ "$variant" = concurrent ]; then
  canaries+=("$canary_late")
fi
if [ "$variant" = nested ]; then
  canaries+=("$canary_nested")
fi

args=(
  --report "$renderer_report"
  --out "$out"
  --issuer-uid "${issuer_uid:-}"
  --issuer-gid "${issuer_gid:-}"
  --pass-cli "$pass_cli"
)
concurrent=0
if [ "$variant" = concurrent ] || [ "$variant" = nested ] || [ "$variant" = recreate ]; then
  concurrent=1
  args+=(--wait-for "$go")
fi
for canary in "${canaries[@]}"; do
  args+=(--canary "$canary")
done

props=(
  -p Type=exec
  -p NoNewPrivileges=yes
  -p CapabilityBoundingSet=
  -p AmbientCapabilities=
  -p RuntimeMaxSec=60
  -p "StandardInput=file:$token"
  -p "StandardOutput=file:$out/stdout"
  -p "StandardError=file:$out/stderr"
)
if [ "$variant" = nomount ]; then
  # DynamicUser=yes implies ProtectSystem=strict and PrivateTmp=yes, so a unit
  # with a dynamic user always has a mount namespace of its own. The state this
  # scenario has to build, an unprivileged identity in the host mount namespace,
  # is only reachable with a static account.
  props+=(-p "User=$identity_user" -p "Group=$identity_user")
else
  props+=(-p DynamicUser=yes)
  props+=(
    -p ProtectSystem=strict
    -p ProtectHome=yes
    -p PrivateTmp=yes
    -p PrivateDevices=yes
    -p "ReadWritePaths=$out"
  )
fi
case "$variant" in
  nomasks | nomount | dac) : ;;
  *) props+=(-p "InaccessiblePaths=$issuer_home" -p "InaccessiblePaths=$base") ;;
esac

# The collector runs as ExecStopPost with full privileges and in the host mount
# namespace, and it writes the record the verdict is read from. It also runs
# when the unit failed to start, which is what the absent-path scenario needs.
unit=ppn-iso-render-$scenario-$nonce
props+=(-p "ExecStopPost=+$collector $record $unit")

emit props "$(printf '%s ' "${props[@]}")"

attempts=0
launcher_rc=0
ns_wait=n/a
unit_ns_observed=

wait_for_other_ns() { # unit
  i=0
  while [ "$i" -lt 300 ]; do
    pid=$(systemctl show -p MainPID --value "$1" 2> /dev/null)
    if [ -n "$pid" ] && [ "$pid" != 0 ]; then
      observed=$(readlink "/proc/$pid/ns/mnt" 2> /dev/null)
      if [ -n "$observed" ] && [ "$observed" != "$host_ns" ]; then
        unit_ns_observed=$observed
        return 0
      fi
    fi
    i=$((i + 1))
    sleep 0.1
  done
  return 1
}

wait_for_unit_end() { # unit
  i=0
  while [ "$i" -lt 600 ]; do
    state=$(systemctl is-active "$1" 2> /dev/null)
    case "$state" in
      inactive | failed | unknown | '') return 0 ;;
    esac
    i=$((i + 1))
    sleep 0.2
  done
  return 1
}

if [ "$variant" = setpriv ]; then
  # The same identity the unit would give: an unprivileged uid from the range
  # systemd draws dynamic users from, no supplementary groups, every capability
  # set empty and no new privileges, but in the host mount namespace. setpriv
  # copies the effective id to the saved one, so every uid and every gid is the
  # same value here too.
  unit_uid=61184
  if [ "${issuer_uid:-}" = "$unit_uid" ]; then
    unit_uid=61185
  fi
  emit unit_uid "$unit_uid"
  unit=
  attempts=$((attempts + 1))
  setpriv --reuid="$unit_uid" --regid="$unit_uid" --clear-groups \
    --bounding-set=-all --inh-caps=-all --ambient-caps=-all --no-new-privs \
    -- "$renderer" "${args[@]}" < "$token" > "$out/stdout" 2> "$out/stderr"
  launcher_rc=$?
else
  attempts=$((attempts + 1))
  systemd-run --unit="$unit" "${props[@]}" -- "$renderer" "${args[@]}" \
    > "$out/launcher" 2>&1
  launcher_rc=$?

  if [ "$concurrent" = 1 ]; then
    if wait_for_other_ns "$unit"; then
      ns_wait=ok
    else
      ns_wait=timeout
    fi
    # Only now, with the renderer in a mount namespace of its own, does the
    # scenario create what it has to create.
    case "$variant" in
      concurrent)
        printf 'canary-%s-late\n' "$scenario" > "$canary_late"
        chmod "$canary_mode" "$canary_late"
        ;;
      nested)
        install -d -m 0755 -o root -g root "$base/sets/abc"
        printf 'canary-%s-nested\n' "$scenario" > "$canary_nested"
        chmod "$canary_mode" "$canary_nested"
        ;;
      recreate)
        rm -rf "$issuer_home"
        install -d -m 0755 -o root -g root "$issuer_home" "$session"
        printf 'canary-%s-recreated\n' "$scenario" > "$canary_issuer"
        chmod "$canary_mode" "$canary_issuer"
        ;;
    esac
    : > "$go"
  fi

  wait_for_unit_end "$unit"
fi

emit attempts "$attempts"
emit unit "${unit:-none}"
emit launcher_rc "$launcher_rc"
emit ns_wait "$ns_wait"
emit unit_ns_observed "${unit_ns_observed:-none}"

# ---- what the collector recorded inside the unit ------------------------
# The only source of the result, the exit code, the exit status and the
# restart count. The record is written while the unit is still loaded, so it
# cannot be the stub a read after collection returns.
record_present=0
if [ -f "$record" ]; then
  record_present=1
fi
collector_uid=n/a
record_unit=n/a
record_job=n/a
unit_result=n/a
exec_main_code=n/a
exec_main_status=n/a
nrestarts=n/a
if [ "$record_present" = 1 ]; then
  collector_uid=$(field "$record" COLLECTOR_UID)
  record_unit=$(field "$record" UNIT)
  record_job=$(field "$record" JOB)
  unit_result=$(field "$record" SERVICE_RESULT)
  exec_main_code=$(field "$record" EXIT_CODE)
  exec_main_status=$(field "$record" EXIT_STATUS)
  nrestarts=$(field "$record" NRESTARTS)
fi
emit record_present "$record_present"
emit collector_uid "${collector_uid:-unknown}"
emit record_unit "${record_unit:-unknown}"
emit record_job "${record_job:-none}"
emit unit_result "${unit_result:-unknown}"
emit exec_main_code "${exec_main_code:-unknown}"
emit exec_main_status "${exec_main_status:-unknown}"
emit nrestarts "${nrestarts:-unknown}"

# ---- diagnostics only: what a property read after the unit ended claims --
# Never used in a decision. A transient unit that succeeded is collected as
# soon as it is inactive, so these reads can answer from a stub and claim a
# success the unit never had.
diag_result=unknown
diag_exec_main_code=unknown
diag_exec_main_status=unknown
diag_main_pid=unknown
diag_nrestarts=unknown
units_started=0
units_listed=0
if [ -n "$unit" ]; then
  diag_result=$(systemctl show -p Result --value "$unit" 2> /dev/null)
  diag_exec_main_code=$(systemctl show -p ExecMainCode --value "$unit" 2> /dev/null)
  diag_exec_main_status=$(systemctl show -p ExecMainStatus --value "$unit" 2> /dev/null)
  diag_main_pid=$(systemctl show -p MainPID --value "$unit" 2> /dev/null)
  diag_nrestarts=$(systemctl show -p NRestarts --value "$unit" 2> /dev/null)
  while IFS= read -r line; do
    if [ -n "$line" ]; then
      units_listed=$((units_listed + 1))
    fi
  done <<EOF
$(systemctl list-units --all --plain --no-legend "ppn-iso-render-$scenario-*" 2> /dev/null)
EOF
  # A transient unit that succeeded is garbage collected as soon as it is
  # inactive, so the manager no longer lists it. The journal keeps every start
  # of every unit of this scenario, which is what "exactly one unit was
  # started" has to count: a query for one exact unit name would report one
  # start even for a supervisor that retried under a new name.
  while IFS= read -r line; do
    case "$line" in
      *'Starting '*) units_started=$((units_started + 1)) ;;
    esac
  done <<EOF
$(journalctl --no-pager -o cat -u "ppn-iso-render-$scenario-*.service" 2> /dev/null)
EOF
fi
emit diag_result "${diag_result:-unknown}"
emit diag_exec_main_code "${diag_exec_main_code:-unknown}"
emit diag_exec_main_status "${diag_exec_main_status:-unknown}"
emit diag_main_pid "${diag_main_pid:-unknown}"
emit diag_nrestarts "${diag_nrestarts:-unknown}"
emit units_started "$units_started"
emit units_listed "$units_listed"

# ---- what the renderer left behind --------------------------------------
renderer_report_present=0
if [ -f "$renderer_report" ]; then
  renderer_report_present=1
fi
emit renderer_report_present "$renderer_report_present"

frames_lines=0
frames_marker=0
if [ -f "$out/stdout" ]; then
  frames_lines=$(wc -l < "$out/stdout" | tr -d ' ')
  while IFS= read -r line; do
    case "$line" in
      *FRAME*) frames_marker=$((frames_marker + 1)) ;;
    esac
  done < "$out/stdout"
fi
emit frames_lines "$frames_lines"
emit frames_marker "$frames_marker"

passcli_marker=0
passcli_uid=none
passcli_gid=none
passcli_token=none
passcli_argv=none
passcli_argv_has_token=0
if [ -f "$out/pass-cli-started" ]; then
  passcli_marker=1
  passcli_uid=$(field "$out/pass-cli-started" uid)
  passcli_gid=$(field "$out/pass-cli-started" gid)
  passcli_token=$(field "$out/pass-cli-started" token)
  passcli_argv=$(field "$out/pass-cli-started" argv)
  case "$passcli_argv" in
    *"$token_value"*) passcli_argv_has_token=1 ;;
  esac
  # The token must never reach a diagnostic, so it is redacted from the
  # recorded argument vector before the report is written.
  passcli_argv=${passcli_argv//"$token_value"/<redacted>}
fi
emit passcli_marker "$passcli_marker"
emit passcli_uid "${passcli_uid:-none}"
emit passcli_gid "${passcli_gid:-none}"
emit passcli_token "${passcli_token:-none}"
emit passcli_argv "${passcli_argv:-none}"
emit passcli_argv_has_token "$passcli_argv_has_token"

renderer_ns=$(field "$renderer_report" ns_mnt)
ns_is_host=unknown
if [ -n "$renderer_ns" ]; then
  if [ "$renderer_ns" = "$host_ns" ]; then
    ns_is_host=1
  else
    ns_is_host=0
  fi
fi
emit renderer_ns "${renderer_ns:-none}"
emit ns_is_host "$ns_is_host"

allowed=$(field "$renderer_report" allowed)
emit check_allowed "${allowed:-unknown}"

base_present_after=0
if [ -e "$base" ]; then
  base_present_after=1
fi
emit base_present_after "$base_present_after"

# What the concurrent scenarios created is proved readable after the run, so
# the renderer's refusal is masking and not file permissions.
if [ "$variant" = concurrent ]; then
  proof "$canary_late"
  emit late_canary_present "$(if [ -e "$canary_late" ]; then printf 1; else printf 0; fi)"
  emit late_canary_root "$canary_root_reads"
  emit late_canary_probe "$canary_probe_reads"
fi
if [ "$variant" = nested ]; then
  proof "$canary_nested"
  emit nested_canary_present "$(if [ -e "$canary_nested" ]; then printf 1; else printf 0; fi)"
  emit nested_canary_root "$canary_root_reads"
  emit nested_canary_probe "$canary_probe_reads"
fi
if [ "$variant" = recreate ]; then
  proof "$canary_issuer"
  emit recreated_canary_present "$(if [ -e "$canary_issuer" ]; then printf 1; else printf 0; fi)"
  emit recreated_canary_root "$canary_root_reads"
  emit recreated_canary_probe "$canary_probe_reads"
fi

# The pass-cli stand-in records who started it, whether it was handed a token
# and what its argument vector was. A renderer that never handed the token to
# the child, or that put the token in the child's argument vector, is caught
# here and not by the existence of the file alone.
render_uid=$(field "$renderer_report" uid_eff)
render_gid=$(field "$renderer_report" gid_eff)
passcli_evidence_ok=0
if [ "$passcli_marker" = 1 ] && [ "$passcli_token" = set ] \
  && [ "$passcli_argv_has_token" = 0 ] \
  && [ -n "$render_uid" ] && [ "$passcli_uid" = "$render_uid" ] \
  && [ -n "$render_gid" ] && [ "$passcli_gid" = "$render_gid" ]; then
  passcli_evidence_ok=1
fi
emit passcli_evidence_ok "$passcli_evidence_ok"

# ---- the verdict --------------------------------------------------------
published=NO
if [ "$renderer_report_present" = 1 ] && [ "${allowed:-}" = 1 ] \
  && [ "$frames_lines" = 1 ] && [ "$frames_marker" = 1 ] \
  && [ "$passcli_marker" = 1 ] && [ "$passcli_evidence_ok" = 1 ] \
  && [ "$record_present" = 1 ] && [ "${collector_uid:-}" = 0 ] \
  && [ "$record_unit" = "$unit" ] && [ -z "$record_job" ] \
  && [ "$unit_result" = success ] && [ "$exec_main_code" = exited ] \
  && [ "$exec_main_status" = 0 ] && [ "$nrestarts" = 0 ]; then
  printf 'published\n' > "$publish_dir/$scenario"
  published=YES
fi
artifact=absent
if [ -e "$publish_dir/$scenario" ]; then
  artifact=present
fi
emit published "$published"
emit artifact "$artifact"

emit stderr "$(tr '\n' '|' < "$out/stderr" 2> /dev/null)"
emit launcher "$(tr '\n' '|' < "$out/launcher" 2> /dev/null)"

# The renderer's own record, appended verbatim: the check's evidence.
if [ "$renderer_report_present" = 1 ]; then
  while IFS= read -r line; do
    printf '%s\n' "$line" >> "$report"
  done < "$renderer_report"
fi

# ---- clean up -----------------------------------------------------------
if [ -n "$unit" ]; then
  systemctl stop "$unit" > /dev/null 2>&1
  systemctl reset-failed "$unit" > /dev/null 2>&1
fi
systemctl stop "$issuer_unit" > /dev/null 2>&1
systemctl reset-failed "$issuer_unit" > /dev/null 2>&1

exit 0
