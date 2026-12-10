# Security model

This document states what the project promises, what it does not promise, and
which parts of the promise exist in the tree today. It is written for a reviewer
who has to decide whether to trust the tool with a Proton Pass account and with
root on a NixOS host.

The model it describes is the one the runtime is being built to. Several parts
of it are not in the tree yet, so read the status section first: a guarantee and
an intention look the same on the page otherwise.

## 1. Status at this revision

| Element | State | Where |
| --- | --- | --- |
| Broker: create, grant, revoke a one-hour viewer token | implemented, in shell | `bin/proton-pass-issuance.sh` |
| Wrapper transport: the target receives the token on standard input | implemented, in shell | `bin/proton-pass-deploy` |
| Supplied token: `--token-file`, no broker, no revocation | implemented, in shell | `bin/proton-pass-deploy` |
| Native issuer in a dedicated account | implemented, in shell | `module.nix` |
| Renderer confined in a per-invocation transient unit | not implemented | — |
| Private pipe carrying only the token to the renderer | not implemented | — |
| Frame protocol between the renderer and root | implemented and unit-tested in the crate; nothing in the module and no binary uses it | `src/frame.rs` |
| Generation-bound spec and its validation | implemented and unit-tested in the crate; the module emits no spec document | `src/spec.rs`, `src/validate.rs` |
| Token and personal-access-token id handling | implemented and unit-tested in the crate; nothing in the module calls it | `src/token.rs` |
| Runner entry point | implemented as the crate's second binary | `src/runner_entrypoint.rs`, `src/bin/runner-entrypoint.rs` |
| Verdict record written by the unit's `ExecStopPost` | implemented as a test stand-in | `tests/record/collect.sh`, `tests/isolation/collect.sh` |
| Publish rule | implemented in the test supervisors only | `tests/record/supervisor.sh`, `tests/isolation/supervisor.sh` |
| Record suite | present: 36 checks, container and virtual machine | `tests/record.nix`, `tests/record/` |
| Isolation suite | present: 317 checks, container and virtual machine | `tests/isolation.nix`, `tests/isolation/` |
| Runtime entry point | one multi-call binary (`proton-pass-nix`) plus `runner-entrypoint`; `--version` exits 0; six operations have a fixed argument grammar, `deploy` accepts any arguments; every operation exits 70 | `src/main.rs`, `src/bin/runner-entrypoint.rs` |

The four pure modules exist and are unit-tested, and the crate builds two
binaries: `proton-pass-nix` and `runner-entrypoint`. No runtime operation is
implemented: each of the seven operations refuses with exit code 70 once its
argument grammar accepts the invocation, and an invocation the grammar refuses
exits 2 without any effect.

Until the runtime slice lands, the shipped deployment path is the shell one that
the README's Security section describes: the renderer runs as root, in the same
process tree as the installer, with no transient unit and no verdict record. The
token reaches it on the standard input it inherits from `proton-pass-apply`, and
the rendered files come back as a tar archive on a temporary file, not as
frames. The confinement and the verdict in sections 2, 4 and 7 do not apply to
that path. A reviewer deciding today should read the README section as the
description of what runs, and this document as the description of what the code
is being changed into.

## 2. Roles and flows

Three parties take part in a deployment.

**The broker** holds Proton Pass authority. It creates a personal access token,
grants that token read access to the items the templates reference, and revokes
it. It never renders a file and never sees a rendered value.

**The renderer** holds the viewer token and the Proton Pass CLI. It signs in to
Proton Pass with the token, reads the granted items, renders the templates and
writes the results as frames. It runs confined: in a per-invocation transient
unit, under an effective uid that is distinct from root, from the issuer account
and from every other invocation, with no capabilities and with the issuer's
session and the installed secrets masked from it.

**The installer** is root. It chooses every destination before it reads a byte
of the stream, applies the owner, group and mode the generation declares, records
the services a rotation has to restart, and publishes the new set by swapping a
symlink.

Three flows reach the same renderer.

**Native.** The broker runs as the issuer account on the host being activated,
the account named by `vaultUser`. It owns the whole token life cycle: create,
grant, recovery when a step fails, and revoke. A private pipe carries only the
viewer token from the broker to the renderer. Nothing else crosses that pipe: no
file name, no path, no ownership, no metadata. The frame stream comes back on a
separate channel. That pipe is part of the design and not of the tree: today the
token reaches the renderer on the standard input it inherits from the installer.

**Wrapper-issued.** The broker stays on the workstation, which keeps the token's
id and therefore the authority to revoke it. The target receives the token on
standard input, which for `--target` means over the SSH connection. The
workstation revokes the token before it activates the generation, and stops with
an error if the revocation fails.

**Supplied token.** With `--token-file` there is no broker and no revocation. The
caller owns the token's lifetime and its scope. The wrapper opens the file once,
before the build, checks the opened descriptor rather than the path, and sends
that descriptor's content to the target; replacing the path during the build has
no effect.

In all three flows the templates in the flake decide which items the token is
granted, and the token can read every field of each granted item: Proton Pass
grants access per item, not per field. Before it issues a token the wrapper
prints the host and every vault and item to standard error. It does not ask for
confirmation.

## 3. Trust boundaries

Stated plainly, without the assumption that any of these parties is honest.

**Root on the target can do anything.** It reads every installed secret, the
token while the renderer runs, and the verdict record. In the native flow it also
reads the issuer's Proton Pass session and the key beside it, and can act as the
issuer: read every item the account can read and issue new tokens. The renderer's
confinement bounds what a compromised renderer reaches; it does not bound root.

**The SSH account on the target is root for practical purposes.** It runs store
programs through passwordless `sudo`, including the generation's
`switch-to-configuration`, and it can copy closures to the host. For a remote
deployment its shell also carries the command and the command's standard input to
`sudo`, so the token passes through it and it can read the token until the
workstation revokes it or it expires.

**The renderer can read what it is for.** It holds the viewer token, every field
of every granted item, the templates it renders, and the values it produces. It
cannot write the verdict record: the record directory is root-owned with mode
`0700`, and the collector that writes it runs with full privileges.

**Other local users on the target are kept out of the token and the values.** The
token never appears in a command argument; it reaches the Proton Pass CLI's login
in the child process's environment, which root and processes of the same uid can
read, and in the confined design that uid belongs to one invocation. Installed
files default to `root:root` with mode `0400`. Templates and `pass://` references
are a different matter: they live in the Nix store, which every local user can
read, and in any binary cache that receives the closure. Never put a literal
secret in a template, and keep token files outside the flake directory, because a
`path:` flake copies its whole directory into the store.

**The flake is trusted code.** Its templates decide which items the token is
granted, and nothing outside the flake limits that list. It supplies the code that
runs as root on the target, and the Proton Pass CLI the wrapper runs on the
workstation when `pass-cli` is not on `PATH`. Review changes to templates as
code, and deploy only flakes whose writers you trust with every item the Proton
account can grant.

**Anyone who can edit a referenced item controls bytes in the rendered file.**
Unless `multiline` is set, the renderer refuses a file whose value contains LF or
CR, and evaluation refuses a template with a carriage return or a placeholder
that spans lines. That stops added lines only, and only in formats that end lines
with those two characters; YAML, for one, also breaks lines on U+2028. A
single-line value can still change later settings in a configuration file, so
the recommended form is one value per file, read through systemd's
`LoadCredential`. A `pass://` name resolves to the first match, and when granting
the broker tries each part as a name before trying it as an id, so a vault or item
whose name equals an id is chosen first.

**What stays on disk.** Each rendered set persists as plaintext with the owner,
group and mode it was installed with, until `proton-pass-prune` removes it.
Pruning is manual; it keeps every set a generation in the system profile still
references and every set published in the last 24 hours. Before reusing an
installed set, the module checks the set's manifest and that each file exists; it
does not check contents or permissions.

## 4. The verdict

The renderer runs in a per-invocation transient unit. Whether its output may be
published is decided from a record that the unit's `ExecStopPost` writes, never
from a unit property read after the launcher exits.

Two traps make the alternatives unusable, and both are pinned by tests.

*The launcher's exit code is not evidence.* A renderer that dies from a signal
after writing the whole stream leaves the launcher reporting success. The stream
is complete, the exit status of the launcher is zero, and the run was still a
failure.

*A property read after collection resurrects a stub that reports success.* Once
the unit is collected, systemd keeps a stub whose properties still say the run
succeeded. When the record is missing, a property read cannot tell a clean run
from a run whose record was never written.

The publish rule is a conjunction. All of the following must hold:

- the record exists;
- the collector that wrote it ran as uid 0;
- the main process exited normally, not from a signal, with status zero;
- the unit result is success;
- the unit's `Job` is empty;
- the frame stream is complete;
- the supervisor did not cancel the invocation.

A missing record is failure. There is no fallback to a property read, to the
launcher's exit code, or to "the files look right".

Both test supervisors read the verdict from that record. The isolation suite's
supervisor requires the same record conditions — the record exists, the collector
that wrote it ran as uid 0, the main process exited normally with status zero,
the unit result is success and the record's `Job` is empty — and adds the
renderer's own evidence: the entry check allowed the run, exactly one frame was
emitted, and the Proton Pass CLI stand-in was started with the token in its
environment and not in its argument vector. It also requires that the record
names the unit the verdict is about, and that the unit was not restarted.

The record is written from `ExecStopPost` because systemd runs that command after
the service stops in every case, including a failed start and a timeout, and
passes it the unit result and the main process's exit code and status in the
environment. The collector's command line is prefixed with `+`, so systemd runs
it with full privileges, outside the unit's user, capability and file-system
namespace restrictions. That is what keeps the verdict out of the renderer's
reach. The collector writes nothing to standard output, because that stream
carries the frames.

## 5. What the tests prove

### The verdict record

`tests/record.nix` runs as a NixOS virtual machine test through
`lib.recordTest`, and as a container test through `lib.containerRecordTest`. CI
runs the virtual machine on x86-64 and the container on ARM64, because hosted
ARM64 runners have no KVM; both build against the nixpkgs revision pinned in
`tests/nixpkgs.nix`. The suite drives three stand-ins from `tests/record/`: a
renderer, a collector and a supervisor. It makes 36 checks, and the publish rule
it pins is the one section 4 states.

| Scenario | What it demonstrates |
| --- | --- |
| `ok` | The rule publishes, and every field it needs is present: record written, collector uid 0, normal exit with status zero, unit result success, empty `Job`, complete frames. The record directory is `0700` and root-owned. |
| `kill15` | The renderer dies from `TERM` after writing the whole stream. The launcher reports zero and the frames are complete, and the record still refuses. This is the trap that rules out the launcher's exit code. |
| `kill9` | The same with `KILL`. |
| `exit3` | A non-zero exit status is refused and is visible in the record. |
| `timeout` | A hanging renderer is ended by the manager's deadline, not by the test's own watchdog. The record says timeout, the collector still ran as uid 0, and the unit carries `Type=exec`, `DynamicUser=yes`, `NoNewPrivileges=yes` and the secrets base in `InaccessiblePaths`. The unit is gone afterwards. |
| `external-stop` | A renderer that traps `TERM`, writes the final frame and exits zero turns a cancellation into a clean exit. Only the unit's `Job`, or a result that is not success, exposes it. |
| `client-killed` | Losing the launcher client still produces a record, and that record does not claim a clean exit. The unit is gone afterwards. |
| `forge` | A hostile renderer that tries to write the verdict itself is denied, and the collector's record is the one that counts. |
| `drop-record` | With the record removed, the rule refuses with "no record", while a post-hoc property read would have claimed success. This is the trap that rules out reading unit properties. |
| `selfdestruct` | When the supervisor itself dies, the unit is still gone, the record was still written, and no renderer or launcher is left behind. |

The suite proves the verdict. It does not prove the confinement: nothing in it
checks what the confined renderer can or cannot read, which is what the
isolation suite below is for. Its frame stream is a stand-in with a fixed end
marker; the runtime decides completeness with the frame protocol in
`src/frame.rs`, which requires exactly the announced number of payloads and then
end of stream, and treats a trailing byte as an error.

### The isolation suite

`tests/isolation.nix` drives a stand-in renderer inside a per-invocation
transient unit and shows what the confined process can reach. It runs as a NixOS
virtual machine test through `lib.isolationTest` and as a container test through
`lib.containerIsolationTest`; CI runs the virtual machine on x86-64 and the
container on ARM64, for the same reason as the record suite. Its fixtures are
`tests/isolation/renderer.sh`, `pass-cli.sh`, `issuer.sh`, `collect.sh` and
`supervisor.sh`, and it makes 317 checks over fifteen scenarios. The container
and the virtual machine run the same test script, so both make the same 317
checks. The six scenarios the suite gained are three new worlds, each run twice:
with the mask in place and with the mask dropped. They are a mask below a
mode-`0700` ancestor that belongs to the issuer identity, a real submount
buried under a masked ancestor, and a masked path that contains a space.

The renderer stand-in runs a trusted entry check immediately before it reads the
token from standard input, and it records the offset of file descriptor 0 before
the check, after it and at the end, so a refused run is shown to have consumed
nothing. The check refuses unless all of the following hold:

- the four uids of the process — real, effective, saved and file-system — are
  one value, that value is not 0, and it is not the issuer identity; and the
  same holds for the four gids;
- no supplementary group other than the effective gid is present;
- every capability set is empty and `NoNewPrivs` is 1;
- an issuer identity is known, and at least one canary is configured: an unknown
  issuer identity and an empty canary list each make the check refuse rather
  than pass on the parts it can see;
- every canary behind a required mask is unreadable. The supervisor has already
  proved that root and an ordinary unprivileged account can read it, so a
  refusal here is masking and not file permissions;
- the mount the kernel resolves for each canary — the visible mount at or above
  it — is a mask: a tmpfs that is not the root mount, read-only, whose mount
  point has mode `0000`. The file-system type alone is refused, because a host
  whose root is a tmpfs answers tmpfs for an unmasked path, and so does a
  writable `TemporaryFileSystem`.

  The visible mount is not the longest mount point in the table. The table
  lists every mount of the namespace, including the ones a later mount buried,
  and the mount point field escapes a space, a tab, a newline and a backslash
  as three octal digits — `\040`, `\011`, `\012` and `\134` — so an escaped
  mount point never matches the path it covers. The check therefore reads
  `mount_id` and `parent_id`, unescapes the mount point of every line from left
  to right, and walks the tree from the root of the namespace: at each step it
  enters the child whose mount point is the path or an ancestor of it, and
  among siblings the shortest mount point wins, because a lookup in the parent
  mount crosses into the shallower child mount before it can reach deeper
  dentries in that mount. An
  overmount of the same mount point is a child of the mount it covers, so the
  walk reaches it and stops on the newest one. Every mount that covers the path
  and that the walk did not enter is recorded as hidden, and the longest of
  them is named, so a buried mount shows in the evidence instead of being the
  answer.

  Read-only is an or: the mount options carry `ro`, or the superblock options
  do. Section 7 says why a mask may carry the flag in only one of the two
  lists, and what the suite pins.

  The mode of the mount point is read with `stat`, which needs every ancestor
  of the masked path to be traversable. It is not in the documented production
  layout: the issuer home is mode `0700` and belongs to the issuer identity,
  and `ProtectHome=yes` does the same for anything under `/home`. When `stat`
  fails with `EACCES` the mode is not read at all — the report records the mode
  as `unknown` and records that the read was denied — and the mask is proved
  from the mount table alone: not the root mount, a tmpfs, read-only. The check
  does not refuse a working mask for a permission the process does not hold.
  The consequence is the one to weigh: when the renderer cannot stat the
  covering mount point the mode evidence is absent, and the mount table is the
  whole proof.

What the renderer cannot forge is the record and the published artefact, and
they are what the verdict rests on. The record is the one the unit's
`ExecStopPost` collector wrote into a root-owned `0700` directory
(`tests/isolation/collect.sh`), and it is read rather than a unit property read
after the unit is collected; the property reads that remain are labelled
diagnostics and feed no decision. The artefact is written by the supervisor into
a directory of its own, which the renderer cannot write. Everything in the
output directory is a cooperative self-report: that directory is mode `1777` and
in the unit's `ReadWritePaths`, because the Proton Pass CLI stand-in records
itself there under the renderer's own uid, and the renderer's own report and the
frame stream land there too. Those files show what a well behaved run leaves
behind and they catch an accident — a token in an argument vector, the hand-over
of another value. A renderer that simply exits zero produces a genuinely clean
record — collector uid 0, result success, exit code exited, status 0, empty
`Job`, no restart — and it holds the real token on standard input, so it can
compute the digest the supervisor compares and write every one of those files
itself. The record therefore proves abnormal termination (a signal, a non-zero
exit, a timeout, an external stop, a restart), which cannot be forged, and it
does not prove that the renderer behaved. The supervisor's publish rule asks
for both halves: the self-report has to say that the entry check allowed the
run, that exactly one frame was emitted and that the CLI stand-in was started
with the token in its environment and not in its argument vector, and the
record has to say that the collector ran as uid 0 and that the main process
exited normally with status zero, with a successful unit result, an empty
`Job` and no restart. A forged self-report could satisfy the first half; it
cannot be stopped by the record. The entry check is a guard for a trusted
renderer in a misconfigured unit, not a guard against a hostile renderer; the
real defence is that the renderer binary is trusted code from the flake.

What bounds the self-report is what the supervisor does with it:

- every key copied out of the renderer's report is prefixed with `renderer_`,
  so a line the renderer writes can never take the place of a field the
  supervisor computed;
- a key that appears twice is not evidence, because the last line would win and
  the first would be invisible: the supervisor counts the duplicates in the
  record and in the CLI stand-in's record and accepts neither when it finds one,
  and the test's own parser marks every duplicate key of the supervisor's report
  and fails the scenario;
- the CLI stand-in records its argument vector hex encoded, so a newline inside
  an argument can neither forge a key of that record nor hide a leaked token
  from a scan of the whole file;
- it records a digest of the token value it was handed, and the supervisor
  compares that digest with the digest of the value it wrote, so a hand-over of
  another value is caught;
- the whole of that record is scanned for the token value before any single
  line of it is read, so a record that carries the token anywhere is not
  evidence of a clean hand-over, whatever its keys say;
- and every regular file the renderer can leave behind in the output directory
  is scanned for the token value.

Every one of these holds in every scenario the suite runs, and none of them is
provoked: no scenario makes the renderer forge the output directory. What the
suite establishes is that a well behaved run is clean and that the guards would
notice a leak, not that a hostile renderer is stopped by them.

| Scenario | Variant | What it demonstrates |
| --- | --- | --- |
| `positive` | `full` | Both masks are in place. The entry check passes, the token is read, the CLI stand-in is started with the token in its environment, one frame is emitted, the record says the run was clean, and the supervisor publishes. |
| `masks-dropped` | `nomasks` | Every mask is dropped and the canary is readable, so the check refuses before it reads the token: no frame, no CLI, nothing published. |
| `no-mount-sandboxing` | `nomount` | No mount sandboxing at all, under a static unprivileged account in the host mount namespace, because a dynamic user always brings a namespace of its own. The check refuses. |
| `vacuous-canary` | `dac` | Masks are dropped and every path is mode `0700`, so the canary test cannot refuse; the mount evidence is what refuses, and the refusal names it. |
| `no-unit` | `setpriv` | No unit at all: the check runs under the identity the unit would give, in the host mount namespace, and refuses. No unit was started, so there is no record. |
| `required-path-absent` | `absent` | A required mask names a path that does not exist. The unit fails closed, the renderer never runs, and the manager does not create the path itself. |
| `first-deploy-concurrent` | `concurrent` | A canary created while the renderer is alive, in a namespace of its own, stays hidden. |
| `nested-concurrent` | `nested` | A path created below a masked directory while the renderer is alive is covered by the ancestor mask and needs no mount of its own. |
| `mask-defeated` | `recreate` | A masked path deleted and recreated while the renderer is alive becomes readable and the check refuses; the other mask still holds. |
| `private-ancestor` | `private-ancestor` | A mask below a mode-`0700` ancestor that belongs to the issuer identity, so the renderer cannot traverse the ancestor and cannot stat the mount point of the mask. The mode is unknown and the read is recorded as denied; the mask is proved from the mount table alone, the canary behind it is hidden, and the run is published. |
| `unmasked-ancestor` | `private-ancestor-unmasked` | The same world with that one mask dropped. The canary test cannot refuse, because the path is unreadable to the renderer anyway; the mount evidence is what refuses, and the refusal names it. The other mask still holds. |
| `submount-buried` | `submount` | A bind mount of a host directory appears below a masked ancestor while the renderer is alive, after the namespace of the unit is set up, and it reaches that namespace. The mount table keeps a line for it; the walk does not enter it, names it as the hidden mount, and the check passes. |
| `unmasked-submount` | `submount-nomasks` | The same world with every mask dropped. The visible mount is the submount itself, which is not a tmpfs, and the check refuses. |
| `space-path` | `space` | A masked path that contains a space, quoted in the unit's `InaccessiblePaths`. The mount point is unescaped before it is compared, the canary is covered by the mask at the path with the space, and the run is published. |
| `unmasked-space` | `space-nomasks` | The same world with every mask dropped. The canary is readable and no mask covers it. |

The submount scenario creates its mount after the namespace of the unit exists. A
mount that was already in place when that namespace was built is a different
case, and no scenario exercises it. The systemd the tests pin answers it in the
unit's own namespace: before it overmounts an inaccessible path it tries to
unmount everything below that path, and it ignores the result of that attempt.
A mount that predates the unit is therefore normally gone rather than buried,
which is why the scenario has to create its own. The check answers the buried
case as well, by construction — the walk does not enter a mount that a later
mount covers, and reports it as hidden — but that path is only pinned for a
mount created while the renderer is alive, and the unmount below the mask is
best effort.

What the suite does not establish is listed in section 6: the renderer, the
issuer and the CLI are stand-ins, the issuer side is a second dynamic unit rather
than the real issuer, and no scenario drives a saved uid of 0 or a writable
`TemporaryFileSystem`.

### The runner image

`tests/runner-image.sh` builds `runner/Dockerfile` and then runs the real
entrypoint — the crate's `runner-entrypoint` binary, not a shell script — with
stub `config.sh` and `run.sh` mounted at their real paths. Nothing registers with
GitHub and no real token is used, because the stubs record what the entrypoint
handed them. The test pins:

- the registration token reaches the configuration step in its environment, and
  appears in no argument vector, in no readable command line, in no diagnostic,
  and not in the environment of the run step;
- both steps get null standard input, the entrypoint does not run as root, and
  the run step replaces the entrypoint process instead of being its child;
- the argument vector handed to the configuration step is exact, for a
  repository scope that names no runner group and for an organisation scope that
  names a dedicated one;
- a runner name and labels of their own are handed over unchanged, and an empty
  name or label variable counts as unset, so the default name and the default
  labels are used;
- an organisation scope without a dedicated group, the reserved default group in
  any letter case, an unusable group name, an unusable URL and a missing or blank
  token are all refused, and a refused registration starts neither step;
- exactly one line is read from standard input, and the entrypoint does not wait
  for the end of the stream;
- the exit status of a failed configuration, and of the run step, is the
  container's exit status;
- the KVM feature follows the accessibility of `/dev/kvm`, and an existing
  `NIX_CONFIG` is preserved either way;
- the image still carries a working runner and a working Nix for the non-root
  user.

A token line that carries a NUL is refused by the entrypoint itself, and the
image test reaches that refusal: a shell variable and an argument can carry no
NUL, so the line is piped straight into the container, `docker run --interactive`
hands standard input over untouched, and the test asserts the exit status 1, the
token diagnostic on standard error, and that neither step ran.

One refusal is still not reachable from the image test and is pinned by the
crate's own unit tests instead: an environment value that is not valid UTF-8 is
refused rather than read as unset. The variables that refuse it are `RUNNER_URL`,
`RUNNER_GROUP`, `NIX_CONFIG`, `RUNNER_NAME` and `RUNNER_LABELS`. The name and the
labels are refused before the token is read, so no token is consumed for a
registration that will not happen; a label that cannot be read decides which
workflow jobs schedule onto the runner, so replacing it with the default would
register a runner nobody asked for.

### The validators, the spec and the token

The crate's pure modules — the validators, the spec, the frame protocol and the
token — are unit-tested, and the package build runs those tests: at this
revision 110 library tests and 3 tests in the runtime entry point pass. They pin
the following, and nothing in the module calls any of it yet.

**Character classes** (`src/validate.rs`). Every class is checked by hand, one
byte at a time, and each predicate is deliberately distinct:

- a secret file name is 1 to 80 bytes, the first an ASCII letter or digit, the
  rest ASCII letters, digits, `.`, `_` or `-`;
- an issuer account starts with an ASCII letter or `_` and continues with ASCII
  letters, digits, `_` or `-`;
- a file owner or group starts with an ASCII letter, digit or `_` and continues
  with ASCII letters, digits, `_`, `.` or `-`;
- a service basename starts the same way and continues with ASCII letters,
  digits, `_`, `.`, `@`, `:` or `-`;
- a unit name is a service basename followed by `.service`;
- a set id is exactly 64 bytes of `0-9` and `a-f`;
- a digit run is a non-empty run of ASCII digits.

The tests compare every predicate with a second description of the same class
written as byte tables, over a deterministic generated corpus, and refuse a
hostile byte in every position of every class.

**The generation-bound spec** (`src/spec.rs`). The document is read three times:
a probe that accepts an object only, refuses a duplicate top-level key and reads
the schema version, so an unknown version is refused before this build's fields
are interpreted; a shape check that refuses an array where the schema has an
object; and the typed document, which refuses an unknown field, a duplicate key
at any depth, a missing field and a wrong scalar type. Content is then validated
in a fixed order — the set id, the three paths the generation fixes, each file's
name, owner and group, mode, services and path, the uniqueness of the file
names, the uniqueness of the destinations, the absence of a destination that
is a path-component prefix of another or of `base`, and every grant. Only four
modes are
accepted: `0400`, `0440`, `0600` and `0640`. A path must be absolute, free of
control characters — NUL among them, and the Unicode class, so a C1 control is
refused with the rest — and must have no component that is empty, `.` or `..`,
which also refuses the root path alone, a doubled slash and a trailing slash:
`/var/lib/../../etc/shadow` is refused here rather than left for the installer
to resolve, and the empty path has a variant of its own. `base`, `pending`,
`manifest` and every file's `path` must be pairwise distinct, which has its own
error variant too: two entries with the same lexical destination would let the
second overwrite the first, and a file whose destination is the pending file or
the manifest would be read as one of them. The check is lexical: symlinks, bind
mounts and case-insensitive file systems are the installer's problem. A grant component admits the ASCII
space and refuses every other whitespace character — the separators U+00A0,
U+2028 and U+2029 among them, which a notice that checks only for control
characters would print as ordinary text — refuses a component made of nothing
but spaces, and refuses the Unicode format characters in addition to the empty
value, a leading dash, `/`, `{`, `}` and any control character. That
invisible class is the one `crate::token::is_format_character` defines — 435
code points in all, the format characters plus the non-format invisible ones
such as the variation selectors and the blank fillers — so a hostile flake
cannot make the operator's grant notice show something other than what was
granted. The space is admitted
because the module's own extraction of a `pass://` reference admits it and a
Proton Pass item may be named with spaces. No refusal carries a value from the
document, except the schema version number.

**The token and the id** (`src/token.rs`). A token is at most 1024 bytes, carries
at most one assignment prefix, exactly one `::`, the `pst_` tag and exactly 64
bytes after it, every one of those bytes an ASCII graphic character; the key on
the right of the separator is unpadded URL-safe base64 whose trailing bits are
canonical, so a key that decodes to the same bytes as its canonical form while
being a different string is refused. An id that may reach an argument vector is
non-empty, at most 128 bytes, does not start with a dash, and carries no Unicode
control character, no Unicode whitespace and no invisible character — the
Unicode classes on purpose, so a C1 control, a Unicode separator and an
invisible or bidirectional-control character are refused with their ASCII
counterparts. The invisible class is the 435-code-point one defined in
`crate::token::is_format_character`. An id also refuses any `/`, any `..` sequence and a value that is exactly `.`:
an id that may be joined onto a directory must not be able to name the
directory itself or another one. A dot that is part of a longer id is an
ordinary character. The format class is the one
the grant validator refuses as well; it is written out by hand in this module,
so that the crate's dependencies stay one-way. The token type has no debug
output, and no error variant carries input.

### The no-regex lint

`tests/no-regex.sh` runs as a derivation through `lib.noRegexCheck` and in CI.
Its source set is the whole tree minus the paths that are not repository
content — `.git`, `.codegraph`, `target`, `.direnv`, `.aws`, `.agents`,
`.codex`, `__pycache__` and `.pytest_cache` at any depth, plus the
gitignored artefacts and credential names — as an exclusion fileset, and the
checker's own walk skips the same set, so a local run and the build read the
same files and a new top-level file or directory is scanned without having to
be listed. Each file is classified by name, or by its first
bytes when the name says nothing:

- Nix files: the built-in string match, the built-in string split, the option
  type that validates against a pattern and the library's match function — and
  the shell patterns below as well, because Nix files carry embedded shell.
- Shell — `.sh` files, Markdown, YAML workflows, Dockerfiles at any depth, and
  any other file whose first bytes name a shell: the shell's own match operator,
  three option forms of the text search tool, two option forms of the stream
  editor, the report-generating text tool, and the variants of the search tool
  that select the engine by name — the extended one, the recursive one, the
  three that read a compressed stream and the one that searches processes — plus
  its long option form.
- Rust files: the regular-expression crate, its type and its module prefix.
- The crate manifests, `Cargo.toml` and `Cargo.lock`: any line carrying the
  engine's name, which is how a dependency on it would appear.

The comment rule is per language and never borrows an opener from another one. A
shell file skips only a line whose first non-blank character is `#`. A Nix file
skips `#` and a line that is a whole `/* … */` comment with nothing but blanks
after the closing delimiter. A Rust file skips `//` and such a whole-line block
comment. A leading double dash and a leading star open no comment in any of
them — in this tree `--` and `*` open nothing, `//` is an attribute-set merge in
Nix and a path in shell, and `/*` is a dereference in Rust — and the manifests
skip nothing at all, so a line of a manifest is always read as content.

Every occurrence of the search tool's name is checked in Nix and shell files,
not only the first one on a line. An occurrence counts as an invocation when the
name is followed by a space, by a tab or by a closing quote; an occurrence
preceded by a word character is a reference such as a package attribute, and the
scan carries on with the next one on the line. The remainder of the line is cut
at the earliest command or comment separator — a pipe, a semicolon, an
ampersand, a closing parenthesis, a backquote or a hash — so a fixed-string flag
that belongs to another command, to a trailing comment or to the pattern itself
cannot vouch for the invocation. What is left is tokenised, and only its leading
option tokens are read: the scan knows which options consume a value and skips
that value, so a pattern that happens to spell the fixed-string flag is not read
as an option. An invocation of the search tool has to carry the fixed-string flag
in its short or its long spelling; the short options that select an engine are
banned alone and inside a combined cluster, and so are the long option
spellings. The same option scan is applied to the stream editor, which has to
carry none of the banned options. A line that carries the exemption marker
`no-regex-ok` is counted as a marker instead of a violation. The backlog is a
ratchet: each listed file must keep at least one violation, so it can only
shrink, and a file that has become clean has to leave it. With `--release` the
check fails on any violation, any marker and any non-empty backlog. The checker
is exempt from itself, because it necessarily carries the banned spellings as
data.

## 6. What is not claimed

- **Revocation is best effort.** The broker deletes the token after the target
  installs the files, or as soon as a step fails, and stops with an error if the
  deletion fails. If the machine is lost, or the broker and the supervisor die
  together, the token stays valid until it expires one hour after it was issued.
  Revocation does not take back values already read. Proton documents a two-hour
  lifetime for sessions established with a personal access token and immediate
  loss of access when a token is deleted; this project has not tested whether
  such a session outlives its token's expiry.
- **The renderer holds what it reads.** It legitimately holds its viewer token
  and the values it renders for as long as it runs. When it exits and its
  standard input is closed, copies of the token can remain in the service
  manager's descriptors and in the buffers of the SSH transport that carried it.
  The project does not claim to erase them; revocation and expiry are what bound
  the token's life.
- **A shared static render uid would not isolate concurrent sessions.** Two
  deployments running at once would share one uid, and either could read the
  other's files and the other's token from the process environment. The design
  allocates a uid per invocation for that reason. systemd recycles that uid after
  the unit stops, so the renderer must leave nothing it owns behind; a leftover
  file could become readable by a later invocation that receives the same uid.
- **Store integrity and substitution trust are the host operator's
  configuration.** Which substituters the host trusts, who is a trusted user and
  whether the store is verified are not set or checked by this project.
- **Isolation is not established where file-system namespacing is unavailable.**
  The masks are required entries, and systemd does not ignore a listed path that
  does not exist, so a mask that cannot be set up fails the unit instead of
  leaving the path visible; the isolation suite's `required-path-absent` scenario
  pins that, and its `no-mount-sandboxing` scenario pins that the entry check
  refuses a renderer that is already in the host mount namespace. What the manager
  does when it cannot build a namespace at all is still not pinned by any test;
  the design has to fail closed there rather than run the renderer unconfined.
- **The entry check has no negative scenario for two of its own rules.** It
  refuses a saved uid of 0 and it refuses a writable `TemporaryFileSystem`, but
  no scenario drives either: in every run the suite makes, the four uids are one
  value, and no unit it starts sets a `TemporaryFileSystem`. Both refusals are
  therefore established by reading the check, not by a test.
- **No scenario makes the renderer forge the output directory.** The guards on
  the self-report — the prefixed keys, the refusal of a duplicate key, the
  hex-encoded argument vector, the digest of the token, the scan of the whole
  CLI record and the scan of every file in the output directory — hold in every
  run and are provoked by none. A renderer that exits cleanly can forge every
  one of those files, the digest included, because it holds the real token on
  standard input; the record only proves abnormal termination. The record
  directory is pinned by the record suite's `forge` scenario, and the output
  directory is not pinned by anything.
- **The guard on the issuer's gid and the digest of the token are asserted, not
  provoked.** No scenario gives the renderer a gid equal to the issuer's — the
  one scenario that runs without a unit picks an id that avoids the issuer's uid
  and its gid — and no scenario makes the renderer hand the CLI stand-in a
  different value from the one the supervisor wrote.
- **The mount-table fallback accepts a mask whose mount-point mode it could not
  read.** When `stat` on the covering mount point fails with `EACCES`, the mode
  evidence is absent and the mount table is the whole proof. The
  `private-ancestor` scenario pins that the check passes in exactly that state;
  nothing pins what the mode would have been.
- **No scenario pins a mask whose only read-only evidence is in the superblock
  options.** The check accepts `ro` from either option list, and every scenario
  that asserts a mask asserts `ro` in the mount options.
- **The real renderer has no entry check at all.** The entry check exists in the
  isolation suite's stand-in renderer. The renderer that ships, in `module.nix`,
  runs as root in the installer's process tree and checks nothing.
- **The isolation suite drives stand-ins.** Its renderer, its issuer and its
  Proton Pass CLI are shell fixtures, its issuer side is a second dynamic unit
  rather than the module's issuer account, and its frame stream is a line rather
  than the frame protocol.
- **The namespace lock-down is not complete protection.** systemd documents that
  these settings do not extend to submounts created later under a masked path,
  and that a privileged process can undo them. That is why the unit also empties
  the capability bounding set.
- **Value checks are narrow.** A value is not checked against the consumer's
  format; only LF and CR are refused, and only when `multiline` is off. Reuse of
  an installed set checks the manifest and the files' existence, not their
  contents or permissions.

## 7. Operational facts the design depends on

- **systemd 262.2 or later.** That is the version in the nixpkgs revision pinned
  in `tests/nixpkgs.nix`, which the tests and CI build against.
- **The unit must be `Type=exec` with a manager-enforced `RuntimeMaxSec`.**
  systemd's manual states that `RuntimeMaxSec` has no effect on `Type=oneshot`
  services, which terminate as soon as activation completes, and points at
  `TimeoutStartSec` for those. A oneshot renderer would therefore run with no
  deadline. The record suite pins `Type=exec` and shows the manager deadline
  ending a hanging renderer.
- **`InaccessiblePaths`, not `TemporaryFileSystem`, for the required masks.**
  `InaccessiblePaths` makes a path and everything below it inaccessible, and
  nothing can be nested inside it; `TemporaryFileSystem` is the option to use
  when part of a masked tree has to be re-exposed. A path listed without the
  leading dash is not ignored when it does not exist, so the masked paths must
  exist before the unit starts or the unit fails; the record suite's supervisor
  creates them for that reason. systemd also recommends combining these settings
  with dropping `CAP_SYS_ADMIN`, which the unit does by emptying the capability
  bounding set.
- **A mask carries read-only in its mount options, not in its superblock.**
  systemd does not mount a fresh file system for `InaccessiblePaths`: it
  bind-mounts a pre-created inode from `/run/systemd/inaccessible`, chosen by
  the type of the path it covers, and then turns the read-only flag on for that
  mount alone. The file-system type the check then sees is the type of the
  runtime directory the inode comes from, which is a tmpfs on the systems the
  suite runs on. The superblock stays read-write, so a check that demanded `ro`
  in the superblock options would refuse the mask systemd actually sets up; the
  entry check reads read-only from the mount options or from the superblock
  options, whichever carries it. What the suite pins for the masks it creates is
  `ro` in the mount options and mode `0000` on the mount point.
- **Per-operation launchers would be copies.** The runtime takes the operation
  from the launcher's name, so each of the seven operations needs its own
  launcher path. A hard link into the output fails in the Nix build sandbox, so
  each launcher has to be a copy of the binary. A copy adds about 586 KB to what
  a target has to fetch; the `proton-pass-nix` binary built at this revision is
  586,480 bytes on aarch64-linux (the size differs on x86_64-linux). On a store
  with auto-optimisation enabled the copies share one
  inode and add nothing on disk; on a store without it they do not. `package.nix`
  builds the two binaries and no launchers, so no such copy exists in the tree yet.
- **The runner image builds the source the flake builds, without a Nix sandbox.**
  `runner/Dockerfile` builds the crate's `runner-entrypoint` binary inside a
  stage that starts from the pinned Nix image, through `package.nix` with
  `pkgsStatic`, and it hands that package the same fileset the flake hands it —
  a union of `Cargo.toml`, `Cargo.lock` and `src` — so the source the image
  builds is the source the flake builds. The files the stage also holds,
  `package.nix` and `tests/nixpkgs.nix`, stay out of it: passing the whole stage
  directory would give the source a store path the flake does not give, and
  would put a tests directory in Cargo's crate root, where Cargo would look for
  integration tests the fileset does not carry. The build runs with the Nix
  sandbox disabled and without build users, because it already runs inside a
  container, where the sandbox has no privileges to set up. The build context is
  an allowlist: `.dockerignore` denies everything and lets back only the
  manifests, `package.nix`, `tests/nixpkgs.nix` and the crate's own source
  files under `src` — `src/bin/runner-entrypoint.rs`, `src/frame.rs`,
  `src/lib.rs`, `src/main.rs`, `src/runner_entrypoint.rs`, `src/spec.rs`,
  `src/token.rs` and `src/validate.rs` — one entry per file, because the
  broader `!src/**` re-admission lets an untracked file under `src/` through and
  changes the source store path. The binary set is fixed as well: `Cargo.toml`
  declares `autobins = false` (and the same for examples, tests and benches) with
  explicit `[[bin]]` entries, so an untracked `src/bin/*.rs` is no longer
  compiled and shipped. Of the build stage's output only
  the entrypoint binary crosses into the final image, which takes its Nix store
  from a stage of its own.
- **The container variants need Nix's uid range.** The workflow builds the
  container tests with the `uid-range` system feature and auto-allocated uids
  enabled.

## 8. Project policies

**No regular expressions anywhere in the repository.** This is a lint plus
review, not a proof: the lint's own header says it checks interpreted call sites
and that a fixed-string search cannot tell a pattern from a glob or from prose.
The release check fails while any violation, any exemption marker or any backlog
entry remains. At this revision the backlog lists five files: `module.nix`,
`bin/proton-pass-deploy`, `bin/proton-pass-issuance.sh`,
`tests/deploy-wrapper.sh` and `tests/deployment.nix`.

**No bash in the runtime path.** The runtime is the Rust crate under `src/`: the
library forbids unsafe code and states that nothing in it spawns a shell, and
the token type has no debug output, so a token cannot reach a log line. Bash
remains in the tests, in CI and in NixOS's own hooks, where
`system.preSwitchChecks` is a shell snippet that calls a store path; the runtime
exposes a `check-for-switch` operation for it. The runner image still installs
bash for the GitHub runner itself, but its entrypoint is the crate's binary. At
this revision the shipped deployment path is still shell, which is why
`module.nix` and the two scripts under `bin/` are on the lint backlog; the other
two backlog entries are test files.
