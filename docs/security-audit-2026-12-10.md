# Security audit — 2026-12-10

## Scope and bottom line

This audit reviewed every tracked source file, the NixOS module, the shell
deployment path, the Rust crate, the runner image, the CI workflows, and the
test fixtures. It also swept all git history for private keys, PATs, cloud
credentials, and high-risk token patterns.

**No real private keys or PATs are committed, and the audit found no
unauthenticated remote code-execution path.** The tree contains only obvious
test fixtures.

The important context is that the shipped deployment path is still the shell
implementation in `module.nix` and `bin/*`; the Rust runtime operations all exit
`70` as unimplemented. Several strong Rust validators therefore do not protect
the currently shipped path.

The main issues are below, ordered roughly by impact.

## Findings

### 1. Medium — the grant notice can be spoofed with Unicode bidi/invisible characters

**Where:** `bin/proton-pass-issuance.sh:53-65`, fed by `module.nix:451-458`.

`show()` decides whether to print a vault/item name raw using:

```bash
[[ "$1" =~ ^[[:print:]]*$ ]]
```

In UTF-8 locales, glibc classifies U+202E (RIGHT-TO-LEFT OVERRIDE), U+200B
(ZERO WIDTH SPACE), U+00A0 (NBSP), U+180B–U+180F, and other format/blank
characters as printable. This was verified with `iswprint`. They are therefore
printed raw instead of going through `printf '%q'`.

A hostile template can use a name such as `Database` followed by U+200B, or a
bidi override, so the operator's grant notice looks like a benign vault/item
while the token is granted to a different name. This defeats the notice as a
review aid. The flake is already trusted code, so this is primarily a
code-review/supply-chain control failure rather than a standalone
vault-editor exploit.

The same extraction also does not apply the Rust `is_grant_component` rules: a
leading `-` reaches `pass-cli` as an option-like argument. Current `pass-cli`
clap parsing rejects it, so this is a failed deployment (after token creation,
then revocation), not option injection, but it is fragile and inconsistent.

**Remediation:**

- Filter the notice with a real Unicode-aware check, not `[[:print:]]`. Reuse
  the project's format/invisible class, after fixing the gap in finding 5, or
  escape all non-ASCII format/whitespace characters.
- Apply the same grant-component validation at Nix evaluation/issuance time as
  `src/spec.rs` intends.
- Add notice tests with U+202E, U+200B, U+00A0, U+2003, and U+180B.

### 2. Medium — `RUNNER_URL` dot segments bypass the organization runner-group check

**Where:** `src/runner_entrypoint.rs:202-209` and `267-286`.

`is_url_segment()` accepts `.` and `..`. Consequently:

```text
https://github.com/org/.
https://github.com/./repo
https://github.com/../org
```

are all classified as **repository** URLs when `RUNNER_GROUP` is empty. The
exact `resolve_scope` logic was run and all three returned
`Ok(Repository)`.

The runner parses the URL with .NET `UriBuilder`, which normalizes dot
segments. `https://github.com/org/.` becomes an organization path, and
`GetJITRunnerTokenAsync` splits the normalized path to choose the org
registration endpoint. The entrypoint has already omitted `--runnergroup`, so
the runner can fall back to the default organization runner group. This
defeats the explicit control that an org runner must name a dedicated group.

The exact end-to-end behavior also depends on GitHub's handling of the
original URL in the registration call, but the entrypoint's scope decision is
unambiguously wrong and must not be relied on.

**Remediation:** reject path segments equal to `.` or `..` in
`is_url_segment()`, and add tests for the three URLs above, including one with
a non-empty `RUNNER_GROUP` that should also be refused.

### 3. Medium — xtrace can print the PAT to stderr/logs

**Where:** `bin/proton-pass-issuance.sh:68-79,105`, `module.nix:54-63`, and
`bin/proton-pass-deploy:172-174`.

The shell code never explicitly disables xtrace. If the wrapper/native hook
runs with `SHELLOPTS=xtrace` in its environment, or if the issuance path is run
under `bash -x`, bash prints assignments such as:

```text
issued=PROTON_PASS_PERSONAL_ACCESS_TOKEN=pst_...
token=pst_...
```

An exported `SHELLOPTS=xtrace` propagates into child bash scripts and token
assignments are printed. `set +x` in the parent updates the exported
`SHELLOPTS`, so child scripts stop tracing too.

This is most relevant to the issuance path and root-direct/native invocation;
`sudo`'s default environment reset may shield the token-file renderer in some
setups, but that is not a safe assumption.

**Remediation:**

- Add `set +x` at the start of `bin/proton-pass-deploy`, the `with_proton_pat`
  subshell, `render`, `apply`, `fetchForSwitch`, and ideally `issuerCli` (its
  environment loop can otherwise trace every environment value).
- Add regression tests that run the wrapper/renderer with
  `SHELLOPTS=xtrace` and assert the token never appears on stderr.

### 4. Low–Medium — the runner does not isolate `ACTIONS_RUNNER_INPUT_*`

**Where:** `src/runner_entrypoint.rs:553-580`.

The entrypoint validates `RUNNER_URL`, `RUNNER_GROUP`, `RUNNER_NAME`,
`RUNNER_LABELS`, and the stdin token, but the configuration child inherits
every other environment variable. The upstream runner reads **all**
`ACTIONS_RUNNER_INPUT_*` variables case-insensitively.

Consequences include:

- `ACTIONS_RUNNER_INPUT_PAT` can take precedence over the validated stdin
  token.
- `ACTIONS_RUNNER_INPUT_REPLACE`, `DISABLEUPDATE`, `NODEFAULTLABELS`, `AUTH`,
  etc. can alter the registration.
- A lowercase or mixed-case `actions_runner_input_token` can collide with the
  validated uppercase token in the runner's case-insensitive environment map.
- `runner.env_remove(TOKEN_VARIABLE)` removes only the exact uppercase name, so
  other prefixed variables reach `run.sh`; the official runner removes them
  later, but the entrypoint should not rely on that.

**Remediation:** remove every environment key whose name starts with
`actions_runner_input_` case-insensitively from both child environments, then
set the validated token. Add tests with `ACTIONS_RUNNER_INPUT_PAT` and a
lowercase token variable.

### 5. Low — runner identity validation has whitespace and format-class gaps

**Where:** `src/runner_entrypoint.rs:229-259` and `src/token.rs:195-227`.

`is_runner_identity()` rejects control/format characters, but then only
requires **one** graphic character per comma-separated segment. It therefore
accepts names/labels containing:

- U+2028 LINE SEPARATOR and U+2029 PARAGRAPH SEPARATOR;
- U+00A0, U+2000–U+200A, U+202F, U+205F, U+3000 and other non-ASCII
  whitespace;
- U+180B–U+180D and U+180F, which are assigned, zero-width Mongolian free
  variation selectors.

The exact logic was run: `a\u2028b`, `a\u2029b`, `a\u00a0b`, `a\u2003b`,
and `a\u180bb` are all accepted. These can make runner names and labels
visually ambiguous; labels also influence which jobs schedule onto the runner.

The root cause for U+180B–U+180F is that `is_format_character()` omits them.
Comparing the class against Unicode 16.0 `Default_Ignorable_Code_Point` shows
these are the only assigned code points missing; the comment claiming the
Mongolian free variation selectors are unassigned is incorrect. They have
`wcwidth` 0 in glibc.

**Remediation:**

- Require every character in a runner name/label to be an ASCII space or a
  graphic character, while still requiring at least one graphic character per
  segment.
- Add `U+180B..U+180D` and `U+180F` to `is_format_character()` and update the
  class-count/range tests. The class becomes 439 code points.

### 6. Low — source filesets can copy untracked key material into the world-readable Nix store

**Where:** `flake.nix:30-39` and `tests/no-regex.nix:23-57`.

`lib.protonPassNix` includes `./src` recursively. A temporary probe verified
that an **untracked** file under `src/` is included in the resulting source
store path. `.gitignore` does not filter `lib.fileset`, so a file such as
`src/deploy.token`, `src/id_rsa`, or an editor backup can be copied into
`/nix/store` with mode `0444`.

`tests/no-regex.nix` has the same class of issue for the whole tree: its
exclusion list covers `.env`, `*.token`, `*.pat`, and a few directories, but
not names such as `id_rsa`, `*.pem`, `*.key`, `.netrc`, `.npmrc`, or arbitrary
untracked files.

**Remediation:** use an explicit source allowlist (the `.dockerignore`
approach) for `lib.protonPassNix`, and `lib.fileset.gitTrackedWith` or an
equivalent tracked-file source for the lint. Keep both the Nix fileset and the
shell checker's walk in sync.

### 7. Low — the renderer inherits the caller's `PROTON_PASS_PERSONAL_ACCESS_TOKEN`

**Where:** `module.nix:54-70`.

`render` unsets its shell variable `token`, but it never clears a
`PROTON_PASS_PERSONAL_ACCESS_TOKEN` already present in its environment.
`pass-cli inject` therefore inherits it. The test suite assumes the variable
is absent for `inject`, but that only holds because the tests do not set it.

If a caller has a long-lived PAT in the environment, it can reach the renderer
and potentially be used instead of the temporary scoped session.

**Remediation:** `unset PROTON_PASS_PERSONAL_ACCESS_TOKEN` before
rendering/injecting (the temporary assignment for `pass-cli login` still
works), and add a test that sets the variable in the caller environment and
verifies `inject` does not see it.

### 8. Low, conditional on sudoers — the issuer helper forwards security-sensitive environment

**Where:** `module.nix:468-499`.

`issuerCli` preserves the caller's `PATH`, proxy variables, and
`SSL_CERT_FILE`/`SSL_CERT_DIR`/`NIX_SSL_CERT_FILE`. The helper is root-only,
but it is intended to be invoked with `sudo`; if a sudoers rule delegates only
this helper to a non-root user while preserving these variables, that user can
influence the issuer's network trust. The bundled `pass-cli` honors
`HTTPS_PROXY`, `SSL_CERT_FILE`, and `SSL_CERT_DIR` (visible in its binary
strings), so a caller-controlled proxy plus CA bundle can MITM the issuer
session.

`PATH` is also preserved by sudo by default, and `pass-cli` contains
`xdg-open`/`gnome-open` launcher code. The current `login` path was not
confirmed to invoke a launcher, so PATH is unnecessary attack surface rather
than a demonstrated exploit.

**Remediation:** use a fixed `PATH`, drop caller proxy/CA variables or expose
them as explicit module options, and document that sudoers must not preserve
caller environment for the helper. Update the test that currently asserts
`https_proxy` reaches the issuer.

### 9. Low — token-file hardening gaps

**Where:** `bin/proton-pass-deploy:53-78` and `module.nix:54`.

- The permission check uses mode bits only. POSIX ACLs can grant a named user
  or group access while the file still passes the check.
- A FIFO can block the wrapper in `open` before the regular-file check runs.
- There is no size bound; `render` reads the whole file into a shell variable
  with `token="$(cat)"`.

These are local denial-of-service or accidental-exposure risks, but they are
easy to tighten.

**Remediation:** reject non-regular files before opening (and re-check the
opened inode), reject extended ACLs or inspect them with `getfacl`, and enforce
a small size limit before reading.

### 10. Documented limitation — installed-set reuse does not verify content or permissions

**Where:** `module.nix:429-430`.

`installed` checks the set manifest and file existence only. A non-root owner
can modify a secret file or its mode, and subsequent offline/reuse switches
will not detect it. This is explicitly documented in `README.md:469-473` and
`docs/security-model.md`, so it is not a new discovery, but it remains a real
persistence risk.

**Remediation:** prefer root-owned files with `LoadCredential`. If integrity is
required, add a root-only manifest containing expected owner/mode and a keyed
hash/HMAC, taking care not to expose offline-guessable secret hashes to local
users.

## CI/operational key-leak risks

### Live-vault PR workflow

`.github/workflows/pr-live-vault.yml:35-46` runs
`.github/workflows/live-vault.yml` with `PROTON_PASS_TEST_PAT`, and the called
workflow:

- uses `environment: proton-pass-pr`;
- checks out the PR head with `allow-unsafe-pr-checkout: true`;
- runs `tests/live-deployment.sh` from that PR with the PAT in its
  environment.

**The environment protection is the only security boundary.** If
`proton-pass-pr` is missing, unprotected, or allows administrator bypass, a
fork PR can execute code that copies the PAT. The `workflow_run` design runs on
the default branch, so an environment branch restriction does not filter out
PR code; required reviewers are the gate.

The README says to leave **Prevent self-review** unchecked so maintainers can
approve their own runs. That is a deliberate trade-off: one maintainer approval
can expose the PAT to that maintainer's PR code.

**Verify in GitHub settings:**

- `proton-pass-pr` exists, has required reviewers, and has administrator
  bypass disabled.
- Consider enabling **Prevent self-review** or requiring a second reviewer for
  PRs touching `.github/`, `tests/`, `module.nix`, or `bin/`.
- Keep the PAT scoped to the single demo item, use the shortest practical
  expiry, and rotate it after live runs.
- Ideally, separate building/testing PR code from the job that holds the PAT.

### Other operational checks

- **Sudo I/O logging:** the PAT traverses stdin. If sudoers enables
  `log_input`/`log_stdin`, or session recording captures stdin, the token can
  be written to logs. Exclude the deployment commands from such logging.
- **`path:` flakes:** the wrapper does not enforce the README warning. A token
  file inside a `path:` flake directory is copied into the world-readable
  store. Keep token files outside the flake.
- **Store metadata:** templates and `pass://` references are world-readable in
  the store and binary caches. Never put literal secrets in them.
- **Revocation:** remains best-effort; a killed wrapper can leave the temporary
  token valid for up to one hour.

## What looked solid

- No hardcoded real key material in the tree or history.
- Tokens are kept out of command arguments; the wrapper closes the token fd for
  `nix build`, `nix copy`, login, restart, and activation.
- `--token-file` is opened once and checked through the opened descriptor,
  preventing path-replacement races.
- Shell scripts use `set -euo pipefail`, `umask 077`, quoted expansions, and no
  `eval`; Rust forbids `unsafe` and has no shell-spawning runtime code.
- `frame`, `spec`, and `token` are carefully bounded and well-tested; `Token`
  and registration-token types have no `Debug`; errors avoid echoing input.
- The installer validates archive member names exactly, sets owner/mode
  explicitly, writes pending restarts before publishing, and uses a lock plus
  atomic symlink replacement.
- File names, owners/groups, modes, services, set IDs, and paths are tightly
  constrained by the module.
- `prune` fails closed on unreadable generations and validates set IDs before
  using them.
- CI actions are SHA-pinned, Docker bases are digest-pinned, the runner tarball
  is SHA-256-pinned, and `.dockerignore` is a proper allowlist.

## Recommended remediation order

1. Verify the `proton-pass-pr` environment protection and rotate the live PAT
   if there is any doubt.
2. Add `set +x` to token-handling shell paths and fix the grant-notice Unicode
   filtering.
3. Reject runner URL dot segments and clear `ACTIONS_RUNNER_INPUT_*` in the
   runner entrypoint.
4. Fix the `is_format_character` U+180B–U+180F gap and the runner identity
   whitespace check.
5. Switch source filesets to tracked-file/explicit allowlists.
6. Harden the renderer environment, issuer environment, token-file checks, and
   shell grant validation.
7. Add the regression tests described above and run the existing
   NixOS/container suites.

## Verification notes

Targeted verification for the key claims included libc character
classification, the exact Rust validation logic, a fileset probe, `SHELLOPTS`
behavior, and upstream runner source inspection. The full VM test suite was not
run.
