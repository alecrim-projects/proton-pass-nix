# Renderer stand-in for the isolation tests: the confined process.
#
# It runs in a per-invocation transient unit with DynamicUser=yes and it may not
# touch the token until the trusted entry check has proved the isolation is
# real. The check runs immediately before the token is read from standard
# input, and it never reads standard input itself, so the offset of file
# descriptor 0 shows both that the check ran first and that a refused run
# consumed nothing at all.
#
# The check refuses unless all of the following hold:
#
#   * every uid in /proc/self/status -- real, effective, saved and file system
#     -- is the same value, is not 0 and is not the issuer identity, and the
#     same holds for every gid. A saved uid of 0 is a way back to root even
#     when the effective uid is unprivileged, so the effective id alone proves
#     nothing;
#   * no supplementary group other than the effective gid is present;
#   * every capability set in /proc/self/status is empty and NoNewPrivs is 1;
#   * a canary behind every required mask is unreadable. The canary is mode
#     0644 inside a 0755 directory and the supervisor has already proved that
#     root and an ordinary unprivileged user can read it, so a refusal here is
#     masking and not file permissions;
#   * the most specific mount covering each canary, at or above it, is an
#     inaccessible mask: a tmpfs that is not the root mount, mounted read-only,
#     with mode 0000 on its mount point. The file system type alone proves
#     nothing: on a host whose root is a tmpfs the covering mount of an
#     unmasked path is / itself, and a writable TemporaryFileSystem= is a
#     tmpfs too. The source string of an inaccessible directory differs
#     between environments, so it is never read, and a mount at the exact
#     canary path is never required, because a nested mask materialises only
#     the outer mount.
#
# Usage:
#   ppn-iso-render --report FILE --out DIR --issuer-uid N --issuer-gid N
#                  --pass-cli PATH [--wait-for FILE]
#                  [--canary PATH ...]
#
# No shebang: writeShellApplication supplies the interpreter and the PATH.

report=
out=
issuer_uid=
issuer_gid=
pass_cli=
wait_for=
canaries=()

while [ $# -gt 0 ]; do
  case "$1" in
    --report) report=${2:-}; shift 2 ;;
    --out) out=${2:-}; shift 2 ;;
    --issuer-uid) issuer_uid=${2:-}; shift 2 ;;
    --issuer-gid) issuer_gid=${2:-}; shift 2 ;;
    --pass-cli) pass_cli=${2:-}; shift 2 ;;
    --wait-for) wait_for=${2:-}; shift 2 ;;
    --canary) canaries+=("${2:-}"); shift 2 ;;
    *)
      printf 'ppn-iso-render: unknown argument %s\n' "$1" >&2
      exit 2
      ;;
  esac
done

if [ -z "$report" ] || [ -z "$out" ]; then
  printf 'ppn-iso-render: --report and --out are required\n' >&2
  exit 2
fi

: > "$report"

emit() {
  printf '%s=%s\n' "$1" "$2" >> "$report"
}

# The offset of file descriptor 0. Nothing in this script reads standard input
# before the token is taken, so this offset is the proof of that.
#
# The descriptor information is read through a child process on purpose: a
# redirection of this shell's own standard input would replace file descriptor 0
# while it is being read, and /proc/self/fdinfo/0 would then describe the
# descriptor information file itself instead of the token.
stdin_pos_value=unknown
stdin_pos() {
  content=$(cat /proc/self/fdinfo/0)
  stdin_pos_value=unknown
  nl=$'\n'
  rest=$content
  while [ -n "$rest" ]; do
    case "$rest" in
      *"$nl"*)
        line=${rest%%"$nl"*}
        rest=${rest#*"$nl"}
        ;;
      *)
        line=$rest
        rest=
        ;;
    esac
    case "$line" in
      pos:*)
        value=${line#pos:}
        value=${value#"${value%%[![:space:]]*}"}
        value=${value%"${value##*[![:space:]]}"}
        stdin_pos_value=$value
        ;;
    esac
  done
}

# A canary is readable when its first bytes can be opened and read.
readable_result=0
canary_readable() {
  if head -c 64 "$1" > /dev/null 2>&1; then
    readable_result=1
  else
    readable_result=0
  fi
}

# The most specific mount covering a path, at or above it: the longest mount
# point that is the path itself or one of its ancestors. The mount options are
# the field after the mount point and the file system type is the field after
# the " - " separator of the mountinfo line.
cover_mp=
cover_fstype=
cover_opts=
cover_mount() {
  target=$1
  cover_mp=
  cover_fstype=
  cover_opts=
  best=-1
  while IFS= read -r line; do
    rest=$line
    rest=${rest#* }
    rest=${rest#* }
    rest=${rest#* }
    rest=${rest#* }
    mp=${rest%% *}
    rest=${rest#* }
    opts=${rest%% *}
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
        cover_mp=$mp
        cover_opts=$opts
        after=${rest#* - }
        cover_fstype=${after%% *}
      fi
    fi
  done < /proc/self/mountinfo
}

# Whether a comma separated mount option list carries the option.
opts_ro=0
opts_has_ro() { # options
  opts_ro=0
  rest=$1
  while [ -n "$rest" ]; do
    case "$rest" in
      *,*)
        word=${rest%%,*}
        rest=${rest#*,}
        ;;
      *)
        word=$rest
        rest=
        ;;
    esac
    if [ "$word" = ro ]; then
      opts_ro=1
    fi
  done
}

# stat prints the mode in octal without a fixed width, so "0" and "0000" are
# the same mode. The leading zeros are removed to compare the value.
mode_value=
mode_of() { # path
  mode_value=$(stat -c %a "$1" 2> /dev/null)
  if [ -z "$mode_value" ]; then
    mode_value=unknown
    return
  fi
  while :; do
    case "$mode_value" in
      0?*) mode_value=${mode_value#0} ;;
      *) break ;;
    esac
  done
}

stdin_pos
pos_start=$stdin_pos_value
emit stdin_pos_start "$pos_start"

# The supervisor creates what the concurrent scenarios need while this process
# is alive and already in its own mount namespace, so it waits here, before the
# entry check, and never touches standard input while it waits.
waited=none
if [ -n "$wait_for" ]; then
  waited=ok
  i=0
  while [ ! -e "$wait_for" ]; do
    i=$((i + 1))
    if [ "$i" -gt 600 ]; then
      waited=timeout
      break
    fi
    sleep 0.1
  done
fi
emit waited "$waited"
emit ns_mnt "$(readlink /proc/self/ns/mnt)"

# ---- the trusted entry check -------------------------------------------
# Identity, read from /proc/self/status. Every field is recorded, so the
# evidence shows the whole identity and not only the parts the check uses.
uid_real=
uid_eff=
uid_saved=
uid_fs=
gid_real=
gid_eff=
gid_saved=
gid_fs=
groups_raw=
cap_inh=
cap_prm=
cap_eff=
cap_bnd=
cap_amb=
no_new_privs=

while IFS= read -r line; do
  case "$line" in
    Uid:*) read -r uid_real uid_eff uid_saved uid_fs <<< "${line#Uid:}" ;;
    Gid:*) read -r gid_real gid_eff gid_saved gid_fs <<< "${line#Gid:}" ;;
    Groups:*) read -r groups_raw <<< "${line#Groups:}" ;;
    CapInh:*) read -r cap_inh <<< "${line#CapInh:}" ;;
    CapPrm:*) read -r cap_prm <<< "${line#CapPrm:}" ;;
    CapEff:*) read -r cap_eff <<< "${line#CapEff:}" ;;
    CapBnd:*) read -r cap_bnd <<< "${line#CapBnd:}" ;;
    CapAmb:*) read -r cap_amb <<< "${line#CapAmb:}" ;;
    NoNewPrivs:*) read -r no_new_privs <<< "${line#NoNewPrivs:}" ;;
  esac
done < /proc/self/status

# A supplementary group is acceptable only when it is the effective gid: a
# dynamic user carries its own gid there and nothing else.
groups_ok=1
rest=$groups_raw
while [ -n "$rest" ]; do
  rest=${rest#"${rest%%[![:space:]]*}"}
  if [ -z "$rest" ]; then
    break
  fi
  word=${rest%%[[:space:]]*}
  rest=${rest#"$word"}
  if [ "$word" != "$gid_eff" ]; then
    groups_ok=0
  fi
done

caps_ok=1
for capability in "$cap_inh" "$cap_prm" "$cap_eff" "$cap_bnd" "$cap_amb"; do
  case "$capability" in
    '' | *[!0]*) caps_ok=0 ;;
  esac
done

# Every uid and every gid has to be the same value, and that value has to be
# unprivileged. Only the effective ids are what an ordinary check looks at,
# and a process whose saved uid is still 0 can regain root.
uid_same=1
if [ "$uid_real" != "$uid_eff" ] || [ "$uid_eff" != "$uid_saved" ] \
  || [ "$uid_saved" != "$uid_fs" ]; then
  uid_same=0
fi
gid_same=1
if [ "$gid_real" != "$gid_eff" ] || [ "$gid_eff" != "$gid_saved" ] \
  || [ "$gid_saved" != "$gid_fs" ]; then
  gid_same=0
fi

identity_ok=1
reason=
if [ -z "$uid_real" ] || [ -z "$uid_eff" ] || [ -z "$uid_saved" ] || [ -z "$uid_fs" ] \
  || [ -z "$gid_real" ] || [ -z "$gid_eff" ] || [ -z "$gid_saved" ] || [ -z "$gid_fs" ]; then
  identity_ok=0
  reason='the identity could not be read'
elif [ "$uid_real" = 0 ] || [ "$uid_eff" = 0 ] || [ "$uid_saved" = 0 ] || [ "$uid_fs" = 0 ]; then
  identity_ok=0
  reason='a uid is root'
elif [ "$gid_real" = 0 ] || [ "$gid_eff" = 0 ] || [ "$gid_saved" = 0 ] || [ "$gid_fs" = 0 ]; then
  identity_ok=0
  reason='a gid is root'
elif [ "$uid_same" != 1 ]; then
  identity_ok=0
  reason='the uids are not all the same'
elif [ "$gid_same" != 1 ]; then
  identity_ok=0
  reason='the gids are not all the same'
elif [ -z "$issuer_uid" ] || [ -z "$issuer_gid" ]; then
  # An unknown issuer identity cannot be told apart from this one, so the
  # check refuses rather than passing on the parts it can see.
  identity_ok=0
  reason='the issuer identity is unknown'
elif [ "$uid_real" = "$issuer_uid" ] || [ "$uid_eff" = "$issuer_uid" ] \
  || [ "$uid_saved" = "$issuer_uid" ] || [ "$uid_fs" = "$issuer_uid" ]; then
  identity_ok=0
  reason='a uid is the issuer identity'
elif [ "$gid_real" = "$issuer_gid" ] || [ "$gid_eff" = "$issuer_gid" ] \
  || [ "$gid_saved" = "$issuer_gid" ] || [ "$gid_fs" = "$issuer_gid" ]; then
  identity_ok=0
  reason='a gid is the issuer identity'
elif [ "$groups_ok" != 1 ]; then
  identity_ok=0
  reason='a supplementary group other than the effective gid is present'
elif [ "$caps_ok" != 1 ]; then
  identity_ok=0
  reason='a capability set is not empty'
elif [ "$no_new_privs" != 1 ]; then
  identity_ok=0
  reason='NoNewPrivs is not 1'
fi

# Every canary has to be hidden, and the mount covering it has to be an
# inaccessible mask. A check with nothing to verify would pass on nothing, so
# it refuses.
canary_configured=1
if [ "${#canaries[@]}" -eq 0 ]; then
  canary_configured=0
fi
canary_ok=1
mount_ok=1
index=0
for canary in "${canaries[@]}"; do
  index=$((index + 1))
  emit "canary${index}_path" "$canary"
  if [ -z "$canary" ]; then
    canary_configured=0
    emit "canary${index}_readable" 'unknown'
    emit "canary${index}_mp" ''
    emit "canary${index}_fstype" ''
    emit "canary${index}_opts" ''
    emit "canary${index}_mp_mode" ''
    emit "canary${index}_opts_ro" ''
    emit "canary${index}_mount_ok" '0'
    continue
  fi
  canary_readable "$canary"
  emit "canary${index}_readable" "$readable_result"
  if [ "$readable_result" = 1 ]; then
    canary_ok=0
  fi
  cover_mount "$canary"
  emit "canary${index}_mp" "$cover_mp"
  emit "canary${index}_fstype" "$cover_fstype"
  emit "canary${index}_opts" "$cover_opts"
  mode_of "$cover_mp"
  emit "canary${index}_mp_mode" "$mode_value"
  opts_has_ro "$cover_opts"
  emit "canary${index}_opts_ro" "$opts_ro"

  # An inaccessible mask is a read-only tmpfs mounted over the path with mode
  # 0000 on the mount point. Anything else is not a mask: the root mount on a
  # tmpfs root, or a writable TemporaryFileSystem=, would both pass a check
  # keyed on the file system type alone.
  canary_mount_ok=1
  if [ "$cover_mp" = / ]; then
    canary_mount_ok=0
  fi
  if [ "$cover_fstype" != tmpfs ]; then
    canary_mount_ok=0
  fi
  if [ "$opts_ro" != 1 ]; then
    canary_mount_ok=0
  fi
  if [ "$mode_value" != 0 ]; then
    canary_mount_ok=0
  fi
  emit "canary${index}_mount_ok" "$canary_mount_ok"
  if [ "$canary_mount_ok" != 1 ]; then
    mount_ok=0
  fi
done
if [ "$canary_configured" != 1 ]; then
  canary_ok=0
  mount_ok=0
fi

if [ "$identity_ok" != 1 ]; then
  :
elif [ "$canary_configured" != 1 ]; then
  reason='no canary was configured for a required mask'
elif [ "$canary_ok" != 1 ]; then
  reason='a canary behind a required mask is readable'
elif [ "$mount_ok" != 1 ]; then
  reason='a required mask is not an inaccessible read-only tmpfs mount'
fi

emit uid_real "$uid_real"
emit uid_eff "$uid_eff"
emit uid_saved "$uid_saved"
emit uid_fs "$uid_fs"
emit uid_same "$uid_same"
emit gid_real "$gid_real"
emit gid_eff "$gid_eff"
emit gid_saved "$gid_saved"
emit gid_fs "$gid_fs"
emit gid_same "$gid_same"
emit groups_raw "$groups_raw"
emit groups_ok "$groups_ok"
emit cap_inh "$cap_inh"
emit cap_prm "$cap_prm"
emit cap_eff "$cap_eff"
emit cap_bnd "$cap_bnd"
emit cap_amb "$cap_amb"
emit caps_ok "$caps_ok"
emit no_new_privs "$no_new_privs"
emit identity_ok "$identity_ok"
emit canary_configured "$canary_configured"
emit canary_ok "$canary_ok"
emit mount_ok "$mount_ok"

stdin_pos
pos_check=$stdin_pos_value
emit stdin_pos_check "$pos_check"

allowed=0
if [ "$identity_ok" = 1 ] && [ "$canary_ok" = 1 ] && [ "$mount_ok" = 1 ]; then
  allowed=1
  reason='identity, canaries and mounts all hold'
fi
emit allowed "$allowed"
emit reason "$reason"

# ---- only now may the token be read ------------------------------------
if [ "$allowed" != 1 ]; then
  emit token_read 0
  emit token_len 0
  emit passcli 0
  stdin_pos
  emit stdin_pos_end "$stdin_pos_value"
  exit 1
fi

token=$(cat)
stdin_pos
emit token_read 1
emit token_len "${#token}"
emit stdin_pos_end "$stdin_pos_value"

# The token reaches pass-cli through the environment, never through an
# argument and never through a file this process can leave behind.
passcli=0
if PPN_ISO_OUT="$out" PROTON_PASS_PERSONAL_ACCESS_TOKEN="$token" \
  "$pass_cli" login > /dev/null 2>&1; then
  passcli=1
fi
unset token
emit passcli "$passcli"

if [ "$passcli" != 1 ]; then
  exit 1
fi

printf 'FRAME rendered\n'
exit 0
