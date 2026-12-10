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
#   * the mount the kernel resolves for each canary -- the visible mount at or
#     above it -- is an inaccessible mask: a tmpfs that is not the root mount
#     and that is read-only, with mode 0000 on its mount point. The file system
#     type alone proves nothing: on a host whose root is a tmpfs the covering
#     mount of an unmasked path is / itself, and a writable
#     TemporaryFileSystem= is a tmpfs too. The source string of an inaccessible
#     directory differs between environments, so it is never read, and a mount
#     at the exact canary path is never required, because a nested mask
#     materialises only the outer mount.
#
# Two properties of the mount table make the naive "longest mount point that is
# the path or an ancestor of it" answer wrong, so the covering mount is
# resolved from the mount tree instead:
#
#   * the table lists every mount of the namespace, including the ones a later
#     mount buried. A volume mounted at a subdirectory keeps its line when
#     systemd overmounts the ancestor with InaccessiblePaths=, and the buried
#     child is not what the kernel resolves for the path;
#   * the mount point field escapes a space, a tab, a newline and a backslash
#     as \040, \011, \012 and \134, and a required path may contain a space, so
#     an escaped mount point never matches the path it covers.
#
# The mode of the mount point is read with stat, which needs every ancestor of
# the masked path to be traversable. It is not, in the documented production
# layout: the issuer home is mode 0700 and belongs to another account, and
# ProtectHome=yes does the same for anything under /home. When stat therefore
# fails with EACCES the mode is not read at all and the mask is proved from the
# mount table alone -- the read-only mount option, the superblock options, the
# file system type and the fact that the mount is not the root mount -- so a
# working mask is never refused for a permission this process does not have.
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

# ---- the mount table ----------------------------------------------------
# Read once, after the supervisor has finished creating what it creates while
# this process is alive: the namespace of this process does not change while it
# runs, and every canary is checked against the same table.
mi_id=()
mi_parent=()
mi_mp=()
mi_opts=()
mi_fstype=()
mi_sbopts=()
mi_root=

# The mount point field escapes four characters as three octal digits. The
# sequences are consumed left to right, so a backslash that is itself part of
# the path, encoded as \134, cannot be mistaken for the start of another
# sequence.
unescaped=
unescape_mp() { # value
  unescaped=
  urest=$1
  while :; do
    case "$urest" in
      *\\*) : ;;
      *) break ;;
    esac
    head_part=${urest%%\\*}
    urest=${urest#*\\}
    piece="\\"
    take=0
    case "${urest:0:3}" in
      040) piece=' '; take=3 ;;
      011) piece=$'\t'; take=3 ;;
      012) piece=$'\n'; take=3 ;;
      134) piece="\\"; take=3 ;;
    esac
    urest=${urest:take}
    unescaped=$unescaped$head_part$piece
  done
  unescaped=$unescaped$urest
}

read_mountinfo() {
  mi_id=()
  mi_parent=()
  mi_rootfield=()
  mi_mp=()
  mi_opts=()
  mi_fstype=()
  mi_sbopts=()
  while IFS= read -r line; do
    rest=$line
    mi_id+=("${rest%% *}")
    rest=${rest#* }
    mi_parent+=("${rest%% *}")
    rest=${rest#* }
    rest=${rest#* }                 # skip field 3 (major:minor)
    raw_root=${rest%% *}            # field 4: the mount's root within its fs
    unescape_mp "$raw_root"
    mi_rootfield+=("$unescaped")
    rest=${rest#* }                 # skip field 4
    raw_mp=${rest%% *}
    rest=${rest#* }
    mi_opts+=("${rest%% *}")
    rest=${rest#* }
    # Everything after the " - " separator is the file system type, the mount
    # source and the superblock options. A line with no optional field starts
    # with the separator itself, so the separator is stripped either way.
    case "$rest" in
      '- '*) after=${rest#- } ;;
      *) after=${rest#* - } ;;
    esac
    mi_fstype+=("${after%% *}")
    after=${after#* }
    after=${after#* }
    mi_sbopts+=("${after%% *}")
    unescape_mp "$raw_mp"
    mi_mp+=("$unescaped")
  done < /proc/self/mountinfo
}

# The root of this mount namespace: the mount whose parent is not another mount
# of this table, or whose parent is itself.
find_root() {
  mi_root=
  count=${#mi_id[@]}
  i=0
  while [ "$i" -lt "$count" ]; do
    parent=${mi_parent[$i]}
    found=0
    j=0
    while [ "$j" -lt "$count" ]; do
      if [ "$j" != "$i" ] && [ "${mi_id[$j]}" = "$parent" ]; then
        found=1
        break
      fi
      j=$((j + 1))
    done
    if [ "$found" = 0 ]; then
      if [ -z "$mi_root" ] || [ "${mi_mp[$i]}" = / ]; then
        mi_root=$i
      fi
    fi
    i=$((i + 1))
  done
  # No fallback: if no mount has a parent outside this table, there is no
  # usable namespace root and the check must fail closed rather than guess.
}

# Whether a mount point is the path itself or one of its ancestors.
match=0
prefix_match() { # mount point, path
  match=0
  case "$1" in
    /) match=1 ;;
    *)
      case "$2" in
        "$1" | "$1"/*) match=1 ;;
      esac
      ;;
  esac
}

# The mount the kernel resolves for a path: the tree of mount_id and parent_id
# links is walked from the root of the namespace, and at each step the child
# whose mount point is the path or an ancestor of it is entered. Among siblings
# the shortest mount point wins: a lookup in the parent mount crosses into the
# shallower child mount before it can reach deeper dentries in that mount, so
# the shallower one is the visible one and the deeper one is buried under it.
# An overmount of the same mount point is a child of the mount it covers, so the
# walk reaches it and stops on the newest one.
#
# Every mount whose mount point covers the path and that the walk did not
# enter is hidden under a later mount. The longest of them is recorded: it is
# the answer the naive longest-mount-point search would have given.
cover_mp=
cover_opts=
cover_fstype=
cover_sbopts=
cover_chain=()
hidden_count=0
hidden_mp=
cover_mount() { # path
  target=$1
  cover_mp=
  cover_opts=
  cover_fstype=
  cover_sbopts=
  cover_rootfield=
  cover_chain=()
  hidden_count=0
  hidden_mp=

  cur=$mi_root
  if [ -z "$cur" ]; then
    return
  fi
  # The root mount must actually cover the target; otherwise the walk below
  # has no starting point and must not guess.
  prefix_match "${mi_mp[$cur]}" "$target"
  if [ "$match" != 1 ]; then
    return
  fi
  cover_chain+=("$cur")

  steps=0
  while [ "$steps" -lt 64 ]; do
    steps=$((steps + 1))
    best=
    best_len=-1
    i=0
    while [ "$i" -lt "${#mi_id[@]}" ]; do
      if [ "$i" != "$cur" ] && [ "${mi_parent[$i]}" = "${mi_id[$cur]}" ]; then
        prefix_match "${mi_mp[$i]}" "$target"
        if [ "$match" = 1 ]; then
          len=${#mi_mp[$i]}
          if [ -z "$best" ] || [ "$len" -le "$best_len" ]; then
            best=$i
            best_len=$len
          fi
        fi
      fi
      i=$((i + 1))
    done
    if [ -z "$best" ]; then
      break
    fi
    # Fail closed if the depth cap is reached with a matching child still
    # present: returning the last entered mount would hide a deeper mask.
    if [ "$steps" -eq 64 ]; then
      cover_mp=
      cover_opts=
      cover_fstype=
      cover_sbopts=
      cover_rootfield=
      cover_chain=()
      return
    fi
    cur=$best
    cover_chain+=("$cur")
  done

  cover_mp=${mi_mp[$cur]}
  cover_opts=${mi_opts[$cur]}
  cover_fstype=${mi_fstype[$cur]}
  cover_sbopts=${mi_sbopts[$cur]}
  cover_rootfield=${mi_rootfield[$cur]}

  i=0
  while [ "$i" -lt "${#mi_id[@]}" ]; do
    prefix_match "${mi_mp[$i]}" "$target"
    if [ "$match" = 1 ]; then
      on_chain=0
      if [ "${#cover_chain[@]}" -gt 0 ]; then
        for entry in "${cover_chain[@]}"; do
          if [ "$entry" = "$i" ]; then
            on_chain=1
            break
          fi
        done
      fi
      if [ "$on_chain" = 0 ]; then
        hidden_count=$((hidden_count + 1))
        if [ "${#mi_mp[$i]}" -gt "${#hidden_mp}" ]; then
          hidden_mp=${mi_mp[$i]}
        fi
      fi
    fi
    i=$((i + 1))
  done
}

# Whether a comma separated option list carries the option.
opts_has=0
opts_has_word() { # options, word
  opts_has=0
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
    if [ "$word" = "$2" ]; then
      opts_has=1
    fi
  done
}

# stat prints the mode in octal without a fixed width, so "0" and "0000" are
# the same mode. The leading zeros are removed to compare the value.
#
# A mask mount point is out of reach when an ancestor of the masked path is not
# traversable by this process: stat then fails with EACCES and there is no mode
# to read. That is recorded, and the caller proves the mask from the mount table
# instead of refusing on a permission this process does not hold.
mode_value=unknown
mode_denied=0
mode_of() { # path
  mode_value=unknown
  mode_denied=0
  status=0
  message=$(LC_ALL=C stat -c %a -- "$1" 2>&1) || status=$?
  if [ "$status" -eq 0 ]; then
    mode_value=$message
    while :; do
      case "$mode_value" in
        0?*) mode_value=${mode_value#0} ;;
        *) break ;;
      esac
    done
    return
  fi
  case "$message" in
    *': Permission denied') mode_denied=1 ;;
  esac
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
elif case "$issuer_uid" in *[!0-9]*) true ;; *) false ;; esac; then
  identity_ok=0
  reason='the issuer uid is not a number'
elif case "$issuer_gid" in *[!0-9]*) true ;; *) false ;; esac; then
  identity_ok=0
  reason='the issuer gid is not a number'
elif [ "$uid_real" -eq "$issuer_uid" ] 2>/dev/null || [ "$uid_eff" -eq "$issuer_uid" ] 2>/dev/null \
  || [ "$uid_saved" -eq "$issuer_uid" ] 2>/dev/null || [ "$uid_fs" -eq "$issuer_uid" ] 2>/dev/null; then
  identity_ok=0
  reason='a uid is the issuer identity'
elif [ "$gid_real" -eq "$issuer_gid" ] 2>/dev/null || [ "$gid_eff" -eq "$issuer_gid" ] 2>/dev/null \
  || [ "$gid_saved" -eq "$issuer_gid" ] 2>/dev/null || [ "$gid_fs" -eq "$issuer_gid" ] 2>/dev/null; then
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

# The mount table is read here, after the supervisor has created whatever it
# creates while this process is alive, so a mount that propagates into this
# namespace while the check is waiting is part of the evidence.
read_mountinfo
find_root
emit mountinfo_lines "${#mi_id[@]}"
emit mountinfo_root "${mi_root:-none}"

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
    emit "canary${index}_sbopts" ''
    emit "canary${index}_rootfield" ''
    emit "canary${index}_opts_ro" ''
    emit "canary${index}_sbopts_ro" ''
    emit "canary${index}_mp_mode" ''
    emit "canary${index}_mode_denied" ''
    emit "canary${index}_mode_ok" '0'
    emit "canary${index}_hidden" '0'
    emit "canary${index}_hidden_mp" ''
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
  emit "canary${index}_sbopts" "$cover_sbopts"
  emit "canary${index}_rootfield" "$cover_rootfield"
  opts_has_word "$cover_opts" ro
  cover_opts_ro=$opts_has
  emit "canary${index}_opts_ro" "$cover_opts_ro"
  opts_has_word "$cover_sbopts" ro
  cover_sbopts_ro=$opts_has
  emit "canary${index}_sbopts_ro" "$cover_sbopts_ro"
  mode_of "$cover_mp"
  emit "canary${index}_mp_mode" "$mode_value"
  emit "canary${index}_mode_denied" "$mode_denied"
  emit "canary${index}_hidden" "$hidden_count"
  emit "canary${index}_hidden_mp" "$hidden_mp"

  # A mount is read-only when the mount options say so, or when the superblock
  # itself is read-only.
  cover_ro=0
  if [ "$cover_opts_ro" = 1 ] || [ "$cover_sbopts_ro" = 1 ]; then
    cover_ro=1
  fi

  # Under EACCES the renderer cannot read the mount point, so the mount table
  # is the whole proof. A real InaccessiblePaths mask is a bind mount of a node
  # under the runtime directory's inaccessible tree, so its field-4 root is not
  # "/" and it carries nosuid, nodev and noexec. A plain host tmpfs or a
  # TemporaryFileSystem=...:ro has root "/" and lacks at least one of those, so
  # it is refused here even though it is a read-only tmpfs.
  opts_complete=0
  opts_has_word "$cover_opts" nosuid
  nosuid=$opts_has
  opts_has_word "$cover_opts" nodev
  nodev=$opts_has
  opts_has_word "$cover_opts" noexec
  noexec=$opts_has
  if [ "$nosuid" = 1 ] && [ "$nodev" = 1 ] && [ "$noexec" = 1 ]; then
    opts_complete=1
  fi
  root_ok=0
  case "$cover_rootfield" in
    */inaccessible/*) root_ok=1 ;;
    /)
      # A plain host tmpfs or TemporaryFileSystem= with the default mode has
      # no mode= key at all; require an explicit mode=0 (stripped of leading
      # zeros, so mode=000 counts) to accept a root-level mount.
      case ",$cover_sbopts," in
        *,mode=*)
          m=${cover_sbopts##*mode=}
          m=${m%%,*}
          while :; do case "$m" in 0?*) m=${m#0} ;; *) break ;; esac; done
          if [ "$m" = "0" ]; then root_ok=1; fi
          ;;
      esac
      ;;
  esac

  # The mode of the mount point is the third piece of evidence and the only one
  # that needs the path to be reachable. When stat was denied the mount table
  # is the whole evidence, and the check refuses only on what it can see.
  mode_ok=0
  if [ "$mode_denied" = 1 ]; then
    if [ "$cover_ro" = 1 ] && [ "$opts_complete" = 1 ] && [ "$root_ok" = 1 ]; then
      mode_ok=1
    fi
  elif [ "$mode_value" = 0 ]; then
    mode_ok=1
  fi
  emit "canary${index}_mode_ok" "$mode_ok"

  # An inaccessible mask is a read-only tmpfs mounted over the path with mode
  # 0000 on the mount point. Anything else is not a mask: the root mount on a
  # tmpfs root, or a writable TemporaryFileSystem=, would both pass a check
  # keyed on the file system type alone.
  canary_mount_ok=1
  if [ -z "$cover_mp" ] || [ "$cover_mp" = / ]; then
    canary_mount_ok=0
  fi
  if [ "$cover_fstype" != tmpfs ]; then
    canary_mount_ok=0
  fi
  if [ "$cover_ro" != 1 ]; then
    canary_mount_ok=0
  fi
  if [ "$mode_ok" != 1 ]; then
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
