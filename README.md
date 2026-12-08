# Proton Pass secrets for NixOS

I got tired of managing SOPS/AGE keys for my repo, worrying about misconfigurations
and the excessive complexity of it all. I already use Proton Pass via its CLI as my
secret vault anyway, so why not have a single source of truth? You can use a dedicated
Proton account for deployment and protect it with MFA. The deployment account
needs a plan that includes the CLI and personal access tokens (PATs), plus
permission to grant access to the needed items.
[Proton Pass developer features](https://proton.me/pass/developer-features)

You declare Proton Pass references in Nix and `proton-pass-nix` resolves them
during deployment. The deployment machine issues a temporary, scoped PAT to your request.
The target then uses the official `pass-cli` to render and install restricted files
under `/var/lib/proton-pass-secrets/sets`. Service restarts and reboots use
those files offline. Nix builds and caches contain the templates and references,
so put only public text and `pass://` references in your templates.

## Choose how to deploy

Import the NixOS module in both cases. It declares the files each machine needs
and the services that consume them.

* To deploy secrets using your _local_ Proton Pass auth: set up a
[dedicated account](#deploy-with-a-local-nixos-rebuild-switch) as the issuer via
`vaultUser` on your config, then run `nixos-rebuild switch` as usual. During the gen switch, the hook uses a temporary local personal access token
(PAT) that never leaves your machine and then invalidates the token once the missing
keys that your config requires are installed.
* To deploy secrets to a remote machine: run the [deployment wrapper](#deploy-with-the-wrapper)
with `--target USER@HOST`. The remote host receives only a tightly-scoped personal access token
that the requesting workstation revokes at the end of the deployment process.

Either path lets the host reboot and restart services using the installed
files. Use [`rotate`](#rotate-secrets) when only the values in Proton Pass change.

## Configure a host

Add `inputs.proton-pass-nix.url = "github:alecrim-projects/proton-pass-nix";`
to your flake and include `inputs.proton-pass-nix.nixosModules.default` in the
host's NixOS modules. For local development, use a `path:` input pointing to
your checkout.

Prefer one value per file, read by the service through systemd's
`LoadCredential`. The file then holds nothing but the field value, so no
character in it can change how the rest of the file is read. The source stays
owned by root, and the service reads its copy from `$CREDENTIALS_DIRECTORY`:

```nix
{ config, ... }:
{
  services.proton-pass-secrets = {
    enable = true;
    # vault: production, item name: database, field: password
    files.db-password = {
      template = "{{ pass://production/database/password }}";
      services = [ "my-app" ];
    };
  };

  systemd.services.my-app.serviceConfig.LoadCredential =
    "db-password:${config.services.proton-pass-secrets.files.db-password.path}";
}
```

When a service only reads its settings from the environment, an
`EnvironmentFile` is the second choice. Put the secret assignment last: in
systemd's format a value ending in a backslash or holding an unbalanced quote
joins or swallows the line after it. For example, to migrate a Cachix token to
a pass-backed secret, import this host module after adding its token to Proton
Pass and use its pass identifier:

```nix
{ config, lib, ... }:
{
  services.proton-pass-secrets = {
    enable = true;
    files.cachix-env = {
      template = ''
        # vault: infrastructure, item name: cachix, field: token
        CACHIX_AUTH_TOKEN={{ pass://infrastructure/cachix/token }}
      '';
      services = [ "cachix-watch-store" ];
    };
  };

  systemd.services.cachix-watch-store = {
    unitConfig.ConditionPathExists = lib.mkForce [ ];
    serviceConfig.EnvironmentFile = lib.mkForce
      config.services.proton-pass-secrets.files.cachix-env.path;
  };
}
```

Proton Pass inserts field values verbatim, so anyone who can edit a referenced
item controls those bytes in the rendered file. By default the module stops a
value from adding LF or CR line breaks, the line ends systemd recognises:
evaluation fails if a template contains a carriage return or a
`{{ pass://… }}` placeholder that spans lines, and rendering fails, naming the
file, if a value contains LF or CR. Nothing is installed when that happens.
Other separators a consumer's format may recognise are not checked. For
example, PyYAML also breaks lines on U+0085 and U+2028, so a value containing
U+2028 followed by `admin: true` adds a key to a YAML file. Set
`files.<name>.multiline = true` only for a file whose values are meant to span
lines, such as a private key, and keep such a file to one value.

The check does not validate a value against the consumer's format. Quotes,
escapes, line continuations and comment characters reach the file unchanged,
so a single-line value can still alter or hide later settings in an
`EnvironmentFile` or a configuration file. This is why one value per file
through `LoadCredential` is the recommended form.

For an application that opens the file itself, set its required owner, group
and mode explicitly.

List every systemd service that consumes the file in `services`, using names
without the `.service` suffix. The module uses this list to order service
startup and identify which services to restart after rotation.

## Deploy with a local `nixos-rebuild switch`

On a NixOS release that supports `system.preSwitchChecks`, enable the native
hook by naming an account on the host being activated. The issuer keeps a full
Proton Pass session in its home directory, with the session key in plaintext
beside it, so give it a dedicated system account: a private home, no login
shell, no password and nothing else running as it.

```nix
users.users.proton-pass-issuer = {
  isSystemUser = true;
  group = "proton-pass-issuer";
  home = "/var/lib/proton-pass-issuer";
  createHome = true; # mode 0700
};
users.groups.proton-pass-issuer = { };

services.proton-pass-secrets = {
  enable = true;
  vaultUser = "proton-pass-issuer";
};
```

The module warns when `vaultUser` is `root` or a user declared with
`isNormalUser = true`, because every program that account runs can take over
the session.

Set the issuer up in this order, because the pre-switch hook needs a signed-in
session before it can install the first secret set:

1. Switch to a generation with the account, `enable` and `vaultUser`, but
   without `files`. This installs the `proton-pass-issuer` helper.
2. Sign the account in to the dedicated Proton Pass session:

   ```sh
   sudo proton-pass-issuer login
   ```

3. Declare `files` and use the ordinary rebuild command:

   ```sh
   sudo nixos-rebuild switch --flake .#HOST
   ```

The helper runs `pass-cli` as the issuer account and accepts only `login`,
`logout` and `info`, and only from root. It passes on only `PATH`, `TERM`, the
locale, proxy and TLS certificate variables, takes `HOME` from the account
database and starts in `/`, so the caller's other variables (including any
`PROTON_PASS_*` and `XDG_*`) and working directory do not reach the account.
The session lives in `~/.local/share/proton-pass-nix/issuer` in the account's
home, so an existing `vaultUser` keeps its session.

If the configuration needs a secret set that has yet to be installed, the
hook issues a temporary viewer PAT,
renders and verifies the files, and revokes the PAT before activation. A
failed fetch stops the switch. Rebuilds that reuse an installed set can run
offline.

A dedicated account keeps desktop applications and other programs of your
login user away from the session. It does not narrow what the Proton account
can reach, and it does not protect the session from root on that host: root
can read the session and its key, and act as the issuer. Use a Proton account
that holds only what the hosts need.

With `nixos-rebuild --target-host`, the pre-switch hook runs on the remote host.
If the session stays on your workstation, use the wrapper.

## Deploy with the wrapper

Use the wrapper for remote deployment from a workstation with a Proton Pass
session, or for a local deployment without a configured native issuer:

```sh
nix run --inputs-from . proton-pass-nix#deploy -- switch .#HOST
```

Run this from the host flake's directory. `--inputs-from .` takes the wrapper
from the revision locked in that flake's `flake.lock`, so a change to this
repository's default branch does not run on your machine until you update the
lock. This needs two things:

* The input is named `proton-pass-nix`. Under any other name, Nix looks the
  name up in the flake registries instead.
* The input is already in `flake.lock` and matches `flake.nix`. If Nix warns
  that it is not writing a modified lock file, it resolved something the lock
  did not pin, such as a missing input or one whose URL changed, and runs the
  current revision. Stop, run `nix flake lock`, review the change, and run the
  command again.

Alternatively, re-export the app from the host flake, repeating the `apps`
line for each system you deploy from:

```nix
outputs = { self, proton-pass-nix, ... }: {
  apps.x86_64-linux.deploy = proton-pass-nix.apps.x86_64-linux.deploy;
  # nixosConfigurations and other outputs as before
};
```

and run it with `nix run --no-update-lock-file .#deploy -- switch .#HOST`. With
`--no-update-lock-file`, Nix refuses to run if the input is not locked.

Append `--target USER@HOST` for a remote deployment. The SSH account needs
permission to receive Nix closures and run the deployment and activation
commands via passwordless sudo. Use an SSH config alias for custom ports or
IPv6. The deployment machine and target currently need the same Linux
architecture.

The command reuses the logged-in `pass-cli` on your deployment machine or
uses the bundled CLI when it is absent. If you run it from a terminal without
a usable session, it offers browser sign-in on the deployment machine. You
can also sign in separately by replacing `switch` with `login` in the command above.

The command builds the exact NixOS generation from the locked flake. Before
it issues a token, it prints the host and every vault and item the token will
be able to read to standard error. The templates in the flake decide this
list, and the token can read every field of each listed item. The native
`switch` hook prints the same list. The command does not ask for
confirmation. It then
issues a one-hour viewer PAT for the referenced items and streams it to the
target over SSH for remote deployments. The target renders and verifies the
secret files and discards its temporary CLI session. The deployment machine
revokes the PAT before activating the generation. If revocation fails, the
command stops and reports it. The token expires within one hour.

On NixOS versions with `system.preSwitchChecks`, the hook checks for a matching
installed manifest and the expected files. With no local issuer configured,
use `deploy switch` whenever the matching set is missing.

Each distinct secret configuration gets its own directory. A new
configuration does not overwrite files referenced by the running system.
Older sets remain on disk for rollback, including offline rollback, until you
prune them. Stock `nixos-rebuild` can still record a generation in the system
profile before this check runs. A failed check stops the bootloader update and
service activation.

Nothing removes old sets automatically. Run `sudo proton-pass-prune --dry-run`
on the host to see what would go, then `sudo proton-pass-prune` to remove it.
The command is on `PATH` whenever the module is enabled. Each generation
records its set ID in its system closure; for generations built before that,
the command reads the set path from the generation's
`proton-pass-secret-*.service` units. It keeps every set that one of these
generations or their specialisations uses:

- `/run/current-system` and `/run/booted-system`
- `/nix/var/nix/profiles/system` and every `system-*-link` beside it
- every entry under `/nix/var/nix/profiles/system-profiles/`

It also keeps any set published in the last 24 hours, even when no generation
uses it, because a deployment may not have activated it yet. Such a set stays
until that window has passed. The command prints why it keeps each set. It removes
the remaining sets and installer directories that no set uses and that are
older than 24 hours. If it cannot read one of those generations, it stops and
removes nothing. Generations kept anywhere else, such as a custom profile
path or a boot entry with no matching profile generation, are not seen, so
the command can remove a set that only such a generation uses. Delete old
generations first (for example with `nix-collect-garbage --delete-older-than`)
to let their sets go.

Do not run the command while a rebuild, rollback or other change to the system
profile is in progress. It shares a lock with this module's installer and
pre-switch check, but not with the tools that write profile generations.

A kept set keeps the owner, group and mode it was installed with. Changing a
file's `group` or `mode` in Nix creates a new set but does not narrow access
to the old one while a generation still uses it. To withdraw access, delete
the generations that use the old set and prune, or rotate the credential
itself in Proton Pass.

For new service accounts, use root-owned files and systemd `LoadCredential`.
Custom owners and groups specified by name must exist before installation.
If you previously used `switchTokenFile`, remove that option, revoke the old
PAT in Proton Pass, and remove its persistent copy from the target.

## Rotate secrets

Use `rotate` with the same flake revision that defines the active host.
It refreshes the secret files without switching the system. After revoking
any PAT it issued, it restarts each active service listed for a file whose
rendered contents changed. Stopped and failed services stay stopped. Before
publishing changed files, the target records the services to restart in
`/var/lib/proton-pass-secrets/pending-restarts` (readable by root only), and
it clears each entry once that restart succeeds. If revocation, the SSH
connection or a restart fails after the files are published, the new files
remain installed: run `rotate` again to finish the interrupted restarts, even
though the retry finds no changed files. A recorded service that no longer
exists is dropped. To finish pending restarts without a new token, for
example while Proton Pass is unreachable, run `sudo proton-pass-restart-pending`
on the target.

```sh
nix run --inputs-from . proton-pass-nix#deploy -- rotate .#HOST
```

Append `--target USER@HOST` for a remote rotation. The SSH account also needs
permission to run the bundle's `proton-pass-restart-pending` store path via
passwordless sudo. Run the deploy app from the same flake revision as the
host: `rotate` refuses a secrets bundle without a `restart` entry.

For headless automation with an existing PAT, pass `--token-file "$TOKEN_FILE"`
to either `switch` or `rotate`. The target still receives the PAT only for
rendering. The caller manages the lifetime of a supplied PAT. The command
opens the file once, before building, and sends that open file to the target,
so replacing the path during the build has no effect. It refuses the file
unless the opened file is a regular file owned by you or root, with no access
for other users and no group write permission. Symlinks are followed, and
group-readable files are accepted.

Installation publishes the new secret set atomically. Installation and
system activation are separate operations, so a failed activation can
leave the new secrets installed.

The rendered files persist as plaintext under their configured Unix
permissions. Ensure the directory survives reboot if the host uses an
ephemeral root filesystem. The module serves systemd consumers. Credentials
needed during initrd require a separate provisioning path.

See the [Proton Pass token commands](https://protonpass.github.io/pass-cli/commands/personal-access-token/)
and [secret reference syntax](https://protonpass.github.io/pass-cli/commands/contents/secret-references/).

## Updating from an earlier revision

Revisions that include `proton-pass-prune` differ from earlier ones in ways
that need action on your side:

- Every host's set ID changes, so the first switch after the update installs
  the secrets again. That switch needs Proton Pass and cannot run offline.
- A file whose value spans lines, such as a private key, fails to render until
  you set `files.<name>.multiline = true`. Without that option, evaluation
  fails for a template that contains a carriage return, for example from CRLF
  line endings, or a `{{ pass://… }}` placeholder that spans lines.
- `rotate` restarts services through the bundle's
  `proton-pass-restart-pending`. A sudo rule that allowed the SSH account to
  run `systemctl try-restart` must allow that store path instead.
- `rotate` refuses a host built from an earlier revision of this module. Run
  the wrapper from the host flake's locked input, as shown in
  [Deploy with the wrapper](#deploy-with-the-wrapper), so the wrapper and the
  host's module always come from the same revision.
- `--token-file` accepts only a regular file owned by you or root, which other
  users cannot access and its group cannot write. A pipe, `/dev/stdin` or a
  process substitution is refused.
- The module warns when `vaultUser` is `root` or a normal user. A dedicated
  account starts without a session, so sign it in with
  `sudo proton-pass-issuer login` before the next switch that needs new
  secrets.
- The old sets stay on disk. Once no generation uses them, remove them with
  `sudo proton-pass-prune`.

## Security

This section says who can read what, so you can decide whether the tool fits
your setup. Other local users on the deployment machine and the target are
kept out: tokens travel on standard input rather than in command arguments,
and installed files default to `root:root` with mode `0400`. Everyone named
below is trusted with more than that.

The design the runtime is being changed into — a confined renderer, a verdict
record written by the unit, and what the project does not claim — is described
in [docs/security-model.md](docs/security-model.md). It is not what the shell
path does today: the renderer currently runs as root, in the installer's
process tree, with no transient unit and no verdict record.

### The target and its SSH account

The target's root account receives a viewer PAT on standard input (with
`--token-file`, your own PAT; see [Supplied tokens](#supplied-tokens)). For a
remote deployment, so does the SSH account's shell, which carries the command
and its input to `sudo`. Either can use that PAT to read every field of each
granted item, not only the fields the templates reference, until the
deployment machine revokes it or it expires after one hour. Proton Pass grants
access per item, not per field. Keep one item per disclosure boundary: do not
store a value one host must not see in an item another host's template
references.

The SSH account runs Nix store programs through passwordless `sudo`, including
the generation's `switch-to-configuration`, and can copy closures to the host.
Treat it as root on the target.

### Supplied tokens

With `--token-file`, the target receives your PAT with whatever access it
already has. The wrapper neither narrows nor revokes it, so a compromised
target can keep using it until it expires or you delete it. Use one narrowly
scoped PAT per host, granted only the items that host's templates reference.

Keep token files outside the flake directory. A `path:` flake copies its whole
directory into the Nix store, which every local user can read, and file
permissions on the original do not carry over to the copy.

### The native issuer

With `vaultUser`, the host keeps a full Proton Pass session for the issuer
account, with its key in plaintext beside it (`PROTON_PASS_KEY_PROVIDER=fs`).
Root on that host and anything running as the issuer account can use the whole
Proton account: read every item it can read and issue new tokens. Use a
dedicated Proton account that can reach only the items your hosts need, and
the dedicated system account described in
[Deploy with a local `nixos-rebuild switch`](#deploy-with-a-local-nixos-rebuild-switch).

With the wrapper, the issuer session stays on the deployment machine. The
target receives only the temporary PAT, or your own PAT with `--token-file`.

### The flake you deploy

Deploying a flake trusts it with your Proton account. Its templates decide
which items the temporary token is granted, and nothing outside the flake
limits that list. It also supplies the code that runs as root on the target,
and the Proton Pass CLI the wrapper runs on your machine when `pass-cli` is
not on your `PATH`. Before creating a token, the wrapper prints the host and
each vault and item it will grant to standard error. Review changes to
templates as you would review code, and deploy only flakes whose writers you
trust with every item your Proton account can grant.

### Vault editors

Anyone who can edit a referenced item controls bytes in the rendered file.
In an `EnvironmentFile`, a value containing a line break would add settings of
the editor's choosing. Unless you set `files.<name>.multiline = true`, the
renderer rejects a file whose value contains LF or CR. That stops added lines
only, and only in formats that end lines with those two characters: YAML, for
one, also breaks lines on U+2028. A single-line value can still change later
settings: systemd joins the next line onto a value that ends in a
backslash, and an unbalanced quote swallows the lines that follow it. Use one
value per file, consumed through `LoadCredential`, so no file format is
involved and the service receives the value as a whole.

`pass://` names resolve to the first match. Where a vault or item name can be
duplicated, for example by someone else who can write to a shared vault,
reference it by ID. This narrows the problem but does not remove it: when
granting access, the wrapper tries each part as a name before trying it as an
ID, so a vault or item whose name equals that ID is chosen first.

### What stays on disk

Templates are stored in the Nix store, which every local user can read, and in
any binary cache that receives the closure. Never put a literal secret in a
template.

Each set of rendered files stays on disk as plaintext, with the owner, group
and mode it was installed with, until `proton-pass-prune` removes it. Pruning
is manual. It keeps every set published in the last 24 hours and every set
that a generation in the system profile still references;
[Deploy with the wrapper](#deploy-with-the-wrapper) lists the generations it
reads and the ones it cannot see. Removing a group's access in Nix
therefore does not remove its access to the old set, and pruning alone does
not either while the previous generation still references that set. To
withdraw access, delete the generations that reference the old set and then
run `proton-pass-prune`, or change the credential in Proton Pass and at the
service that accepts it. Only changing the credential helps if the value was
already read.

Before reusing an installed set, for example in an offline switch, the module
checks that the set's manifest matches and that each file exists. It does not
check contents or permissions, so a non-root owner that changed its file's
contents or mode goes undetected. Prefer root-owned files, and give services access through
`LoadCredential` rather than ownership.

### Revocation

Revocation is best effort. The deployment machine deletes the temporary PAT
after the target installs the files, or as soon as a step fails, and stops
with an error if the deletion fails. If the wrapper is
killed, the machine loses power, or Proton Pass is unreachable, the token stays
valid until it expires one hour after it was issued. Revocation does not take
back values already read. Proton documents a two-hour lifetime for sessions
established with a PAT and immediate loss of access when a token is deleted;
this project has not tested whether such a session outlives its token's
expiry.

## Integration tests

CI runs in `alecrim-projects/proton-pass-nix` on every pull request targeting
the repository, including PRs from forks. The `deployment` job runs the
wrapper test and the NixOS integration test without Proton credentials on
GitHub-hosted runners, once per architecture:
`deployment (ubuntu-latest)` runs the VM test on x86-64, and
`deployment (ubuntu-24.04-arm)` runs the container test on ARM64, because
hosted ARM64 runners have no KVM. Both build against the nixpkgs revision
pinned in [`tests/nixpkgs.nix`](tests/nixpkgs.nix). The `record` and
`isolation` jobs run the verdict-record and confined-renderer tests the same
way, once per architecture. The `runner-image` job builds the runner
container and runs [`tests/runner-image.sh`](tests/runner-image.sh) against
it on both architectures. PR workflows in forks of this repository skip
these jobs.

Workflows reference third-party actions by commit and the runner image pins
its base images by digest. Dependabot proposes updates weekly.

After PR CI finishes, a workflow from the default branch requests approval to
run the live vault tests against that exact PR commit. The approved job runs
on a GitHub-hosted runner with a dedicated demo PAT and read-only repository
permissions. A separate job publishes `proton-pass/live-pr` on the PR commit.

### Require both PR checks

1. Create the `proton-pass-pr` GitHub Actions environment and allow only the
   default branch. Configure required reviewers and disable protection-rule
   bypass for administrators before adding the PAT. Leave **Prevent
   self-review** unchecked so maintainers can approve runs they trigger.
   Review the exact PR commit and the code it runs before approving a job.
2. In that environment, set `PROTON_PASS_TEST_PAT` to a viewer PAT scoped to
   the `demo-item` login in the `nix-ci` vault. Set the password to the public
   fixture value `proton-pass-nix-ci-fixture-v1`. Keep nothing else in that
   item: an approved PR job, including one from a fork, receives this PAT and
   can read every field of the item. The job can also copy the PAT and keep
   using it after it ends, until the PAT expires or is revoked. Give the PAT a
   short expiry, and revoke and reissue it after approving a run of code you
   did not review in full. For push and manual live
   runs on the default branch, also keep the test PAT in the separate
   `proton-pass-demo` environment and restrict it to the default branch.
3. Once these workflows are on the default branch and have reported a PR
   result, enable **Require status checks to pass** in the default branch's
   ruleset. Require `deployment (ubuntu-latest)`,
   `deployment (ubuntu-24.04-arm)` and `proton-pass/live-pr` with GitHub
   Actions as the source. Waiting for live test approval leaves the status
   pending and blocks merge.

The live job builds the pinned CLI fallback and runs the real executable
against Proton Pass. It checks login, rendering, installation, permissions,
replacement, and preservation of the installed files after a rejected login.
The read-only test PAT is pre-issued, so the wrapper tests cover issuance and
revocation with a fake CLI.

The module uses `pkgs.proton-pass-cli` when available and otherwise packages
a pinned Proton release on x86-64 and ARM64 Linux. Building the renderer
provides its own CLI. The target receives the closure for rendering and installation.

## Self-hosted GitHub Actions runner

The [runner container](runner/Dockerfile) provides GitHub's Linux runner and
Nix on amd64 and arm64. Use it for trusted jobs in a private repository.

```sh
docker build -f runner/Dockerfile -t proton-pass-nix-runner .
docker run --rm --init -i \
  -e RUNNER_URL="https://github.com/OWNER/PRIVATE-REPO" \
  proton-pass-nix-runner < "$RUNNER_TOKEN_FILE"
```

The entrypoint reads the registration token from standard input and hands it
to the runner's configuration step in the `ACTIONS_RUNNER_INPUT_TOKEN`
environment variable, so it never appears in a process's arguments.

The entrypoint is this crate's `runner-entrypoint` binary, built inside the
image against the pinned nixpkgs, so the build context is the repository root.

To run NixOS VM tests with hardware acceleration, add
`--device /dev/kvm --group-add "$(stat -c %g /dev/kvm)"` to the Docker command.
On rootless Podman, use `--group-add keep-groups` with a compatible OCI runtime
and a host account that already has KVM access. The runner enables Nix's KVM
feature when the device is accessible. Nix builds use the container's
isolation. The runner does not require a Docker socket or privileged mode.

## Contributing

Contributions and improvements are much appreciated! Thanks for thinking of contributing.
We have only a couple rules (that we're reasonable about, if you're having issues meeting
requirements, reach out!):

The repository forbids regular expressions and keeps bash out of the runtime
path; both rules, and the files still on the migration backlog, are described
in [docs/security-model.md](docs/security-model.md).

Use Conventional Commits for every commit. Use an imperative subject such as
`fix(runner): validate registration scope`. Try to keep your commit message below
80 characters, but up to 140 is _okay_. See [the commit convention](AGENTS.md#commits).

Unit, integration (using the mocked CLI) and E2E (wherever possible) tests are required for
integration of new functionality into the project.

If you need a hand with anything or found an issue, please reach out to opensource@alecrim.io.
