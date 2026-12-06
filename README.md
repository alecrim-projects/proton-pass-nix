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

* To deploy secrets using your _local_ Proton Pass auth: set up the user that'll be used
as the issuer via `vaultUser` on your config, then run `nixos-rebuild switch`
as usual. During the gen switch, the hook uses a temporary local personal access token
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

As an example, to migrate a Cachix token to a pass-backed secret,
import this host module after adding its token to Proton Pass and
use its pass identifier:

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

Proton Pass inserts field values verbatim, so ensure the value fits the output format.
For a service that accepts systemd credentials, point its `LoadCredential` at the
rendered path. For an application that opens the file itself, set its required
owner, group and mode explicitly.

List every systemd service that consumes the file in `services`, using names
without the `.service` suffix. The module uses this list to order service
startup and identify which services to restart after rotation.

## Deploy with a local `nixos-rebuild switch`

On a NixOS release that supports `system.preSwitchChecks`, enable the native
hook by naming an existing account on the host being activated:

```nix
services.proton-pass-secrets.vaultUser = "alice";
```

Replace `alice` with the account name. As that user, sign in once to the
dedicated Proton Pass session on that host:

```sh
PROTON_PASS_KEY_PROVIDER=fs \
PROTON_PASS_SESSION_DIR="$HOME/.local/share/proton-pass-nix/issuer" \
nix run github:alecrim-projects/proton-pass-nix#deploy -- login .#HOST
```

After signing in, use the ordinary rebuild command:

```sh
sudo nixos-rebuild switch --flake .#HOST
```

If the configuration needs a secret set that has yet to be installed, the
hook issues a temporary viewer PAT,
renders and verifies the files, and revokes the PAT before activation. A
failed fetch stops the switch. Rebuilds that reuse an installed set can run
offline. The `#deploy login` command is only for signing in. After that,
`nixos-rebuild switch` handles both secret installation and system activation.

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

The command builds the exact NixOS generation from the locked flake. It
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
Older sets remain on disk for rollback. Stock `nixos-rebuild` can still
record a generation in the system profile before this check runs. A failed
check stops the bootloader update and service activation.

For new service accounts, use root-owned files and systemd `LoadCredential`.
Custom owners and groups specified by name must exist before installation.
If you previously used `switchTokenFile`, remove that option, revoke the old
PAT in Proton Pass, and remove its persistent copy from the target.

## Rotate secrets

Use `rotate` with the same flake revision that defines the active host.
It refreshes the secret files without switching the system. After revoking
any PAT it issued, it restarts each active service listed for a file whose
rendered contents changed. Stopped services stay stopped. If a restart fails,
the new files remain installed and the command reports the affected services.

```sh
nix run --inputs-from . proton-pass-nix#deploy -- rotate .#HOST
```

Append `--target USER@HOST` for a remote rotation. The SSH account also needs
permission to run `systemctl try-restart` via passwordless sudo.

For headless automation with an existing PAT, pass `--token-file "$TOKEN_FILE"`
to either `switch` or `rotate`. The target still receives the PAT only for
rendering. The caller manages the lifetime of a supplied PAT.

Installation publishes the new secret set atomically. Installation and
system activation are separate operations, so a failed activation can
leave the new secrets installed.

The rendered files persist as plaintext under their configured Unix
permissions. Ensure the directory survives reboot if the host uses an
ephemeral root filesystem. The module serves systemd consumers. Credentials
needed during initrd require a separate provisioning path.

See the [Proton Pass token commands](https://protonpass.github.io/pass-cli/commands/personal-access-token/)
and [secret reference syntax](https://protonpass.github.io/pass-cli/commands/contents/secret-references/).

## Integration tests

CI runs in `alecrim-projects/proton-pass-nix` on every pull request targeting
the repository, including PRs from forks. The `deployment` job runs the
wrapper tests and the NixOS VM test without Proton credentials on a
GitHub-hosted runner. PR workflows in forks of this repository skip these jobs.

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
   fixture value `proton-pass-nix-ci-fixture-v1`. For push and manual live
   runs on the default branch, also keep the test PAT in the separate
   `proton-pass-demo` environment and restrict it to the default branch.
3. Once these workflows are on the default branch and have reported a PR
   result, enable **Require status checks to pass** in the default branch's
   ruleset. Require `deployment` and `proton-pass/live-pr` with GitHub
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
docker build -t proton-pass-nix-runner runner
docker run --rm --init -i \
  -e RUNNER_URL="https://github.com/OWNER/PRIVATE-REPO" \
  proton-pass-nix-runner < "$RUNNER_TOKEN_FILE"
```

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

Use Conventional Commits for every commit. Use an imperative subject such as
`fix(runner): validate registration scope`. Try to keep your commit message below
80 characters, but up to 140 is _okay_. See [the commit convention](AGENTS.md#commits).

Unit, integration (using the mocked CLI) and E2E (wherever possible) tests are required for
integration of new functionality into the project.

If you need a hand with anything or found an issue, please reach out to opensource@alecrim.io.
