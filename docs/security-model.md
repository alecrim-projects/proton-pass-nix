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
| Frame protocol between the renderer and root | declared, its reading and writing methods unimplemented | `src/frame.rs` |
| Generation-bound spec and its validation | declared, unimplemented | `src/spec.rs`, `src/validate.rs` |
| Token and personal-access-token id handling | declared, unimplemented | `src/token.rs` |
| Verdict record written by the unit's `ExecStopPost` | implemented as a test stand-in | `tests/record.nix`, `tests/record/` |
| Publish rule | implemented in the test supervisor only | `tests/record/supervisor.sh` |
| Isolation suite | not present | — |
| Runtime entry point | seven operations with a fixed argument grammar; every operation refuses to run, exit code 70 | `src/main.rs` |

Until the runtime slice lands, the shipped deployment path is the shell one that
the README's Security section describes: the renderer runs as root, in the same
process tree as the installer, with no transient unit and no verdict record. The
confinement and the verdict in sections 2, 4 and 7 do not apply to that path. A
reviewer deciding today should read the README section as the description of what
runs, and this document as the description of what the code is being changed
into.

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
separate channel.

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
renderer, a collector and a supervisor.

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
checks what the confined renderer can or cannot read. Its frame stream is a
stand-in with a fixed end marker; the runtime decides completeness with the frame
protocol, which requires exactly the announced number of payloads and then end of
stream, and treats a trailing byte as an error.

### The isolation suite

No isolation suite exists at this revision. Its purpose, when it is written, is
to show what the confined renderer can reach: that it cannot read the issuer's
session or the installed secrets base, cannot write the verdict or the published
set, cannot see another invocation's state, and that the design fails closed on a
host where the manager cannot build the file-system namespace. None of that is
established by the record suite.

### The no-regex lint

`tests/no-regex.sh` runs as a derivation through `lib.noRegexCheck` and in CI. It
scans Nix files for the built-in string match, the built-in string split, the
option type that validates against a pattern and the library's match function;
shell, Markdown, YAML and Dockerfile files for the shell's own match operator,
three option forms of the text search tool, two option forms of the stream editor
and the report-generating text tool; Rust files for the regular-expression crate,
its type and its module prefix; and manifests for a dependency whose name
contains the engine's name. Every `grep` in the repository must be a fixed-string
search (`grep -F`).

A comment line is skipped. A line that carries the exemption marker
`no-regex-ok` is counted as a marker instead of a violation. The backlog is a
ratchet: each listed file must keep at least one violation, so it can only
shrink, and a file that has become clean has to leave it. With `--release` the
check fails on any violation, any marker and any non-empty backlog.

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
  leaving the path visible. What the manager does when it cannot build a
  namespace at all is not pinned by any test at this revision; the design has to
  fail closed there rather than run the renderer unconfined.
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
- **Per-operation launchers are copies.** The runtime takes the operation from
  the launcher's name, so each of the seven operations needs its own launcher
  path. A hard link into the output fails in the Nix build sandbox, so each
  launcher is a copy of the binary. A copy adds about 586 KB to what a target has
  to fetch; the binary built at this revision is 586,480 bytes. After store
  optimisation the copies share one inode, so they add nothing on disk.
- **The container variants need Nix's uid range.** The workflow builds the
  container tests with the `uid-range` system feature and auto-allocated uids
  enabled.

## 8. Project policies

**No regular expressions anywhere in the repository.** This is a lint plus
review, not a proof: the lint's own header says it checks interpreted call sites
and that a fixed-string search cannot tell a pattern from a glob or from prose.
The release check fails while any violation, any exemption marker or any backlog
entry remains. At this revision the backlog still lists `module.nix`,
`bin/proton-pass-deploy`, `bin/proton-pass-issuance.sh`, `runner/entrypoint.sh`,
`tests/deploy-wrapper.sh`, `tests/runner-entrypoint.sh` and
`tests/deployment.nix`.

**No bash in the runtime path.** The runtime is the Rust crate under `src/`: the
library forbids unsafe code and states that nothing in it spawns a shell, and
the token type has no debug output, so a token cannot reach a log line. Bash
remains in the tests, in CI, in the runner Dockerfile and in NixOS's own hooks,
where `system.preSwitchChecks` is a shell snippet that calls a store path; the
runtime exposes a `check-for-switch` operation for it. At this revision the
shipped deployment path is still shell, which is why those files are on the lint
backlog.
