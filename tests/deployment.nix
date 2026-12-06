# The test machine is a QEMU virtual machine by default. With `container`, it
# is a systemd-nspawn container, which runs on hosts without KVM.
{ pkgs, container ? false }:

let
  inherit (pkgs) lib;
  # Evaluates a host without files, as during the issuer bootstrap.
  evalIssuerHost = vaultUser: users: (pkgs.nixos [ ../module.nix {
    boot.isContainer = true;
    system.stateVersion = lib.trivial.release;
    services.proton-pass-secrets = { enable = true; inherit vaultUser; };
    users.users = users;
    users.groups.proton-pass-issuer = { };
  } ]).config;
  issuerWarnings = config:
    lib.filter (lib.hasPrefix "services.proton-pass-secrets.vaultUser") config.warnings;
  hasIssuerHelper = config:
    lib.any (package: lib.getName package == "proton-pass-issuer") config.environment.systemPackages;
  rootHost = evalIssuerHost "root" { };
  normalHost = evalIssuerHost "alice" { alice.isNormalUser = true; };
  systemHost = evalIssuerHost "proton-pass-issuer" {
    proton-pass-issuer = { isSystemUser = true; group = "proton-pass-issuer"; };
  };
  plainHost = evalIssuerHost null { };
in
assert lib.assertMsg (lib.length (issuerWarnings rootHost) == 1
  && lib.hasInfix "vaultUser is root" (lib.head (issuerWarnings rootHost)))
  "vaultUser = root must produce one warning";
assert lib.assertMsg (lib.length (issuerWarnings normalHost) == 1
  && lib.hasInfix "normal user alice" (lib.head (issuerWarnings normalHost)))
  "a normal vaultUser must produce one warning";
assert lib.assertMsg (issuerWarnings systemHost == [ ])
  "a dedicated system vaultUser must produce no warning";
assert lib.assertMsg (hasIssuerHelper systemHost && hasIssuerHelper rootHost)
  "proton-pass-issuer must be installed with vaultUser and no files";
assert lib.assertMsg (!hasIssuerHelper plainHost)
  "proton-pass-issuer must not be installed without vaultUser";

pkgs.testers.runNixOSTest {
  name = "proton-pass-deployment";

  ${if container then "containers" else "nodes"}.machine = { config, extendModules, lib, pkgs, ... }:
    let
      mockCli = pkgs.writeShellApplication {
        name = "pass-cli";
        runtimeInputs = [ pkgs.coreutils pkgs.gnugrep ];
        text = ''
          # Records what the issuer CLI sees after crossing to its account.
          record() {
            {
              printf 'cwd=%s\n' "$(pwd -P)"
              printf 'user=%s\n' "$(id -un)"
              printf 'umask=%s\n' "$(umask)"
              env | grep -E '^(HOME|PROTON_PASS_|XDG_)' | LC_ALL=C sort
            } > "$HOME/last-call"
            env -0 | while IFS= read -r -d "" variable; do
              printf '%s\n' "''${variable%%=*}"
            done | LC_ALL=C sort > "$HOME/last-names"
          }
          case "$1" in
            info)
              record
              test -f "$PROTON_PASS_SESSION_DIR/authenticated"
              ;;
            logout)
              record
              [[ "$#" == 1 ]]
              rm -rf -- "$PROTON_PASS_SESSION_DIR"
              ;;
            pat)
              record
              test -f "$PROTON_PASS_SESSION_DIR/authenticated"
              case "$2" in
                create)
                  printf '%s' "$4" > "$HOME/issued"
                  printf '%s\n' 'PROTON_PASS_PERSONAL_ACCESS_TOKEN=pst_fixture::key'
                  ;;
                list)
                  printf -- '- [fixture-id]: %s (expires: soon)\n' "$(cat "$HOME/issued")"
                  ;;
                access)
                  test "$*" = 'pat access grant --personal-access-token-id fixture-id --vault-name Test --item-title Service --role viewer'
                  ;;
                delete)
                  test "$*" = 'pat delete --personal-access-token-id fixture-id'
                  rm "$HOME/issued"
                  touch "$HOME/revoked"
                  ;;
                *) exit 1 ;;
              esac
              ;;
            login)
              if [[ -z "''${PROTON_PASS_PERSONAL_ACCESS_TOKEN:-}" ]]; then
                # The issuer's interactive sign-in.
                record
                [[ "$#" == 1 && -t 0 ]]
                mkdir -p -- "$PROTON_PASS_SESSION_DIR"
                touch -- "$PROTON_PASS_SESSION_DIR/authenticated"
                exit 0
              fi
              [[ "$#" == 1 && "$PROTON_PASS_PERSONAL_ACCESS_TOKEN" =~ ^(test-token|rotated-token|lf-token|cr-token|reject-injection|pst_fixture::key)$ ]]
              printf '%s\n' "$PROTON_PASS_PERSONAL_ACCESS_TOKEN" > "$PROTON_PASS_SESSION_DIR"
              ;;
            inject)
              [[ "$#" == 7 && "$2" == --in-file && "$4" == --out-file && "$6" == --file-mode ]]
              [[ "$7" == 0600 && -z "${"$"}{PROTON_PASS_PERSONAL_ACCESS_TOKEN:-}" ]]
              case "$(cat "$PROTON_PASS_SESSION_DIR")" in
                test-token|pst_fixture::key) value=example ;;
                rotated-token) value=updated ;;
                lf-token) value=$'example\nINJECTED=1' ;;
                cr-token) value=$'example\rINJECTED=1' ;;
                *) exit 1 ;;
              esac
              # Like pass-cli inject, keep every byte outside the placeholder.
              template=""
              IFS= read -r -d "" template < "$3" || true
              [[ "$template" == *'{{ pass://Test/Service/password }}'* ]]
              printf '%s' "${"$"}{template//'{{ pass://Test/Service/password }}'/"$value"}" > "$5"
              ;;
            *) exit 1 ;;
          esac
        '';
      };
      secret = config.services.proton-pass-secrets.files.password;
      variant = module: (extendModules { modules = [ module ]; }).config;
      multilineSystem = variant {
        services.proton-pass-secrets.files = {
          password.multiline = true;
          env.multiline = true;
        };
      };
      withTemplate = multiline: template: variant {
        services.proton-pass-secrets.files.password = {
          template = lib.mkForce template;
          inherit multiline;
        };
      };
      failures = system: lib.filter (lib.hasInfix "files.password")
        (map (check: check.message) (lib.filter (check: !check.assertion) system.assertions));
      renders = system: (builtins.tryEval system.system.build.protonPassRender.drvPath).success;
      rejected = template:
        let system = withTemplate false template;
        in lib.any (lib.hasInfix "files.password.multiline = true") (failures system) && !renders system;
      accepted = multiline: template:
        let system = withTemplate multiline template;
        in failures system == [ ] && renders system;
      # Another system generation whose secret set differs from this one's.
      second = extendModules {
        modules = [{
          proton-pass-test.second = true;
          services.proton-pass-secrets.files.password.mode = "0440";
        }];
      };
    in {
      imports = [ ../module.nix {
        options.proton-pass-test.second = lib.mkEnableOption "the second generation";
      } ];
      services.proton-pass-secrets = {
        enable = true;
        package = mockCli;
        vaultUser = "proton-pass-issuer";
        files.password = {
          template = "{{ pass://Test/Service/password }}";
          services = [ "consumer" "idle-consumer" ];
        };
        files.env.template = "# comment\nTOKEN={{ pass://Test/Service/password }}\n";
      };

      users.users.proton-pass-issuer = {
        isSystemUser = true;
        group = "proton-pass-issuer";
        home = "/var/lib/proton-pass-issuer";
        createHome = true;
      };
      users.groups.proton-pass-issuer = { };
      environment.etc."proton-pass-test-path".text = secret.path;
      environment.etc."proton-pass-test-env-path".text =
        config.services.proton-pass-secrets.files.env.path;
      environment.etc."proton-pass-test-multiline-path".text =
        multilineSystem.services.proton-pass-secrets.files.password.path;
      environment.etc."proton-pass-test-multiline-render".source =
        "${multilineSystem.system.build.protonPassRender}/bin/proton-pass-render";
      # Templates whose placeholders could hide a line break fail evaluation.
      environment.etc."proton-pass-test-templates".text =
        assert rejected "{{\n pass://Test/Service/password }}";
        assert rejected "{{ pass://Test/Service/\npassword }}";
        assert rejected "{{ pass://Test/Service/password {{\n}}";
        assert rejected "A=1\r\nB={{ pass://Test/Service/password }}";
        assert accepted true "{{\n pass://Test/Service/password }}";
        assert accepted true "A=1\r\nB={{ pass://Test/Service/password }}";
        assert accepted false "{{ not a reference\n}}\nB={{ pass://Test/Service/password }}\n";
        "checked";
      environment.etc."proton-pass-test-check".source = config.system.preSwitchChecksScript;
      environment.etc."proton-pass-test-apply".source =
        "${config.system.build.protonPassSecrets}/apply/bin/proton-pass-apply";
      environment.etc."proton-pass-test-restart".source =
        "${config.system.build.protonPassSecrets}/restart/bin/proton-pass-restart-pending";
      environment.etc."proton-pass-test-grants".source =
        "${config.system.build.protonPassSecrets}/grants";
      environment.etc."proton-pass-test-second" = lib.mkIf (!config.proton-pass-test.second) {
        source = second.config.system.build.toplevel;
      };
      environment.etc."proton-pass-test-second-apply" = lib.mkIf (!config.proton-pass-test.second) {
        source = "${second.config.system.build.protonPassSecrets}/apply/bin/proton-pass-apply";
      };
      environment.systemPackages = [
        config.system.build.protonPassRender
        config.system.build.protonPassInstall
        pkgs.strace
      ];
      systemd.services.idle-consumer.serviceConfig.ExecStart = "${pkgs.coreutils}/bin/true";
      systemd.services.failed-consumer.serviceConfig = {
        Type = "oneshot";
        ExecStart = "${pkgs.coreutils}/bin/false";
      };
      systemd.services.flaky-consumer.serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        ExecStart = "${pkgs.coreutils}/bin/test ! -e /run/flaky-consumer-fails";
      };
      systemd.services.consumer.serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        DynamicUser = true;
        LoadCredential = "password:${secret.path}";
        ExecStart = pkgs.writeShellScript "read-credential" ''
          [[ "$(cat "$CREDENTIALS_DIRECTORY/password")" =~ ^(example|updated)$ ]]
        '';
      };
    };

  testScript = ''
    machine.start()
    machine.wait_for_unit("multi-user.target")
    machine.fail("systemctl start consumer.service")
    machine.succeed("/etc/proton-pass-test-check /run/current-system test")
    machine.fail("/etc/proton-pass-test-check /run/current-system switch")
    machine.succeed("test \"$(cat /etc/proton-pass-test-grants)\" = \"$(printf 'Test\\tService')\"")
    deploys = "{ find /var/lib/proton-pass-secrets -maxdepth 1 -name '.deploy.*' 2>/dev/null || true; } | sort"
    machine.fail("printf '%s\\n' invalid | /etc/proton-pass-test-apply")
    assert machine.succeed(deploys) == ""
    issuer_home = "/var/lib/proton-pass-issuer"
    session = issuer_home + "/.local/share/proton-pass-nix/issuer"
    assert "sudo proton-pass-issuer login" in machine.fail("/etc/proton-pass-test-check /run/current-system switch 2>&1")
    machine.succeed(f"test \"$(stat -c '%a %U' {issuer_home})\" = '700 proton-pass-issuer'")
    # The helper accepts exactly three subcommands, and only from root.
    for arguments in ["", "pat list", "info extra", "status", "--help", "'info '"]:
        machine.fail(f"proton-pass-issuer {arguments}")
    machine.fail(f"rm -f {issuer_home}/last-call && setpriv --reuid=nobody --regid=nogroup --clear-groups -- $(command -v proton-pass-issuer) info")
    machine.succeed(f"test ! -e {issuer_home}/last-call")
    machine.fail("proton-pass-issuer info")
    # A hostile caller environment and working directory must not reach the
    # issuer account or move its session. The login keeps the terminal.
    machine.succeed(
        "mkdir -p /tmp/hostile && cd /tmp/hostile && "
        "env HOME=/tmp/hostile PROTON_PASS_SESSION_DIR=/tmp/hostile/session "
        "PROTON_PASS_KEY_PROVIDER=keyring PROTON_PASS_EXTRA=1 XDG_DATA_HOME=/tmp/hostile 'XDG_ODD-NAME=1' "
        "NIX_CONFIG='access-tokens = github.com=hostile' TMPDIR=/tmp/hostile 'ODD-NAME=1' "
        "https_proxy=http://proxy.invalid:3128 LC_TIME=C "
        "script -qec 'proton-pass-issuer login' /dev/null"
    )
    # Only the allowlist, what runuser sets for the account and what the
    # scripts set themselves may reach the issuer process.
    names = set(machine.succeed(f"cat {issuer_home}/last-names").split())
    allowed = {
        "PATH", "TERM", "LANG", "LOCALE_ARCHIVE", "SSL_CERT_FILE", "SSL_CERT_DIR", "NIX_SSL_CERT_FILE",
        "http_proxy", "https_proxy", "all_proxy", "no_proxy",
        "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
        "HOME", "USER", "LOGNAME", "SHELL", "PWD", "SHLVL", "_",
        "PROTON_PASS_KEY_PROVIDER", "PROTON_PASS_SESSION_DIR",
    }
    unexpected = {name for name in names if name not in allowed and not name.startswith("LC_")}
    assert not unexpected, f"unexpected issuer environment: {sorted(unexpected)}"
    assert {"https_proxy", "LC_TIME"} <= names, sorted(names)
    machine.succeed(f"test -f {session}/authenticated && test ! -e /tmp/hostile/session")
    machine.succeed(f"test \"$(stat -c '%U %a' {session}/authenticated)\" = 'proton-pass-issuer 600'")
    expected = "\n".join([
        "cwd=/",
        "user=proton-pass-issuer",
        "umask=0077",
        f"HOME={issuer_home}",
        "PROTON_PASS_KEY_PROVIDER=fs",
        f"PROTON_PASS_SESSION_DIR={session}",
    ]) + "\n"
    assert machine.succeed(f"cat {issuer_home}/last-call") == expected
    machine.succeed("cd /tmp/hostile && HOME=/tmp/hostile PROTON_PASS_SESSION_DIR=/tmp/hostile/session proton-pass-issuer info")
    assert machine.succeed(f"cat {issuer_home}/last-call") == expected
    machine.succeed("/etc/proton-pass-test-check /run/current-system switch")
    machine.succeed(f"test -f {issuer_home}/revoked && test ! -e {issuer_home}/issued")
    machine.succeed("proton-pass-issuer logout")
    machine.fail("proton-pass-issuer info")
    machine.succeed("/etc/proton-pass-test-check /run/current-system switch")
    machine.succeed("test -z \"$(find /dev/shm -maxdepth 1 -name 'proton-pass-*')\"")
    machine.succeed("printf '%s\\n' test-token | proton-pass-render > /run/test.tar")
    machine.succeed("test \"$(stat -c '%a %U:%G' \"$(cat /etc/proton-pass-test-path)\")\" = '400 root:root'")
    machine.succeed("systemctl start consumer.service")
    before = machine.succeed("readlink \"$(dirname \"$(cat /etc/proton-pass-test-path)\")\"")
    machine.fail("printf '%s\\n' invalid | proton-pass-render > /run/rejected.tar")
    machine.succeed("test ! -s /run/rejected.tar")
    machine.fail("printf '%s\\n' reject-injection | proton-pass-render > /run/rejected.tar")
    machine.succeed("test ! -s /run/rejected.tar")
    leftover = machine.succeed(deploys)
    machine.fail("head -c 1024 /run/test.tar | proton-pass-install")
    assert machine.succeed(deploys) == leftover
    assert machine.succeed("readlink \"$(dirname \"$(cat /etc/proton-pass-test-path)\")\"") == before
    machine.succeed("proton-pass-install < /run/test.tar")
    assert machine.succeed("readlink \"$(dirname \"$(cat /etc/proton-pass-test-path)\")\"") != before
    pending = "/var/lib/proton-pass-secrets/pending-restarts"
    machine.succeed(f"test ! -e {pending}")
    machine.succeed("/etc/proton-pass-test-restart")
    unchanged = machine.succeed("printf '%s\\n' test-token | /etc/proton-pass-test-apply --report-changes")
    assert unchanged == ""
    machine.succeed(f"test ! -e {pending}")
    invocation = machine.succeed("systemctl show -p InvocationID --value consumer")
    affected = machine.succeed("printf '%s\\n' rotated-token | /etc/proton-pass-test-apply --report-changes")
    assert affected.splitlines() == ["consumer.service", "idle-consumer.service"]
    machine.succeed(f"test \"$(stat -c '%a %U:%G' {pending})\" = '600 root:root'")
    # The rotation stops before its restart step. A retry finds no changed
    # files and still finishes the restart from the record on the target.
    unchanged = machine.succeed("printf '%s\\n' rotated-token | /etc/proton-pass-test-apply --report-changes")
    assert unchanged == ""
    assert machine.succeed(f"cat {pending}").splitlines() == ["consumer.service", "idle-consumer.service"]
    assert machine.succeed("systemctl show -p InvocationID --value consumer") == invocation
    machine.succeed("/etc/proton-pass-test-restart")
    assert machine.succeed("systemctl show -p InvocationID --value consumer") != invocation
    machine.fail("systemctl is-active --quiet idle-consumer.service")
    machine.succeed(f"test ! -e {pending}")
    # Stopped, failed and undefined units are dropped without being started.
    # A unit whose restart fails stays recorded until a later run succeeds.
    machine.fail("systemctl start failed-consumer.service")
    machine.succeed("systemctl is-failed --quiet failed-consumer.service")
    machine.succeed("systemctl start flaky-consumer.service")
    machine.succeed("touch /run/flaky-consumer-fails")
    invocation = machine.succeed("systemctl show -p InvocationID --value consumer")
    machine.succeed(f"printf '%s\\n' consumer.service failed-consumer.service flaky-consumer.service gone.service idle-consumer.service > {pending}")
    machine.fail("/etc/proton-pass-test-restart")
    assert machine.succeed(f"cat {pending}").splitlines() == ["flaky-consumer.service"]
    assert machine.succeed("systemctl show -p InvocationID --value consumer") != invocation
    machine.succeed("systemctl is-failed --quiet failed-consumer.service")
    machine.fail("systemctl is-active --quiet idle-consumer.service")
    machine.fail("systemctl is-active --quiet gone.service")
    machine.succeed("rm /run/flaky-consumer-fails")
    machine.succeed("systemctl start flaky-consumer.service")
    invocation = machine.succeed("systemctl show -p InvocationID --value flaky-consumer")
    machine.succeed("/etc/proton-pass-test-restart")
    assert machine.succeed("systemctl show -p InvocationID --value flaky-consumer") != invocation
    machine.succeed(f"test ! -e {pending}")
    # The record is written before the link is published: when publishing
    # fails, the affected units are already recorded.
    link = "$(dirname \"$(cat /etc/proton-pass-test-path)\")"
    published = machine.succeed(f"readlink {link}").strip()
    machine.succeed(f"rm {link} && mkdir {link} && touch {link}/blocker")
    machine.fail("printf '%s\\n' test-token | /etc/proton-pass-test-apply --report-changes")
    assert machine.succeed(f"cat {pending}").splitlines() == ["consumer.service", "idle-consumer.service"]
    machine.succeed(f"rm -r {link} && ln -s {published} {link}")
    machine.succeed("proton-pass-restart-pending")
    machine.succeed(f"test ! -e {pending}")
    # A record that is not a list of service names is kept for inspection.
    machine.succeed(f"printf '%s\\n' '-bad.service' > {pending}")
    machine.fail("/etc/proton-pass-test-restart")
    machine.succeed(f"test -s {pending} && rm {pending}")
    machine.succeed("printf '# comment\\nTOKEN=updated\\n' | cmp - \"$(cat /etc/proton-pass-test-env-path)\"")
    # A value with a line break cannot add lines unless the file allows it.
    current = machine.succeed("readlink \"$(dirname \"$(cat /etc/proton-pass-test-path)\")\"")
    for token, separator in [("lf-token", "\\n"), ("cr-token", "\\r")]:
        error = machine.fail(f"printf '%s\\n' {token} | /etc/proton-pass-test-apply 2>&1 >/dev/null")
        assert "files.env.multiline = true" in error, error
        assert "INJECTED" not in error, error
        machine.fail(f"printf '%s\\n' {token} | proton-pass-render > /run/rejected.tar")
        machine.succeed("test ! -s /run/rejected.tar")
        assert machine.succeed("readlink \"$(dirname \"$(cat /etc/proton-pass-test-path)\")\"") == current
        machine.succeed("printf updated | cmp - \"$(cat /etc/proton-pass-test-path)\"")
        machine.succeed(f"printf '%s\\n' {token} | /etc/proton-pass-test-multiline-render > /run/multiline.tar")
        machine.succeed(f"printf 'example{separator}INJECTED=1' > /run/expected")
        machine.succeed("tar -xOf /run/multiline.tar password | cmp - /run/expected")
        machine.succeed(f"printf '# comment\\nTOKEN=example{separator}INJECTED=1\\n' > /run/expected")
        machine.succeed("tar -xOf /run/multiline.tar env | cmp - /run/expected")
    machine.succeed("test -z \"$(find /dev/shm -maxdepth 1 -name 'proton-pass-*')\"")
    assert machine.succeed("cat /etc/proton-pass-test-multiline-path") != machine.succeed("cat /etc/proton-pass-test-path")
    boot_id = machine.succeed("cat /proc/sys/kernel/random/boot_id")
    machine.shutdown()
    ${pkgs.lib.optionalString container ''
      # The nixpkgs container driver keeps the stopped container's leader PID.
      # Fail here, not at the job timeout, if a nixpkgs update renames these.
      assert "get_systemd_process" in vars(machine)
      assert {"_notify_ready", "_notify_leader_pid"} <= vars(machine).keys()
      vars(machine).pop("get_systemd_process", None)
      setattr(machine, "_notify_ready", False)
      setattr(machine, "_notify_leader_pid", None)
    ''}
    machine.start()
    machine.wait_for_unit("multi-user.target")
    assert machine.succeed("cat /proc/sys/kernel/random/boot_id") != boot_id
    machine.succeed("systemctl start consumer.service")

    base = "/var/lib/proton-pass-secrets"
    set_link = machine.succeed("dirname \"$(cat /etc/proton-pass-test-path)\"").strip()
    first = set_link.rsplit("/", 1)[1]
    assert machine.succeed("cat /run/current-system/proton-pass-set-id").strip() == first
    second = machine.succeed("cat /etc/proton-pass-test-second/proton-pass-set-id").strip()
    assert len(second) == 64 and second != first
    second_link = f"{base}/sets/{second}"

    # An installer stopped right after it publishes keeps the directory it
    # published, and leaves the previous one for proton-pass-prune.
    machine.succeed("printf '%s\\n' test-token | proton-pass-render > /root/test.tar")
    previous = machine.succeed(f"readlink {set_link}").strip()
    machine.fail("strace -f -qq -o /dev/null -e inject=rename,renameat:signal=TERM proton-pass-install < /root/test.tar")
    published = machine.succeed(f"readlink -e {set_link}").strip()
    assert published != previous
    machine.succeed(f"test -f {set_link}/password")
    orphan = previous.removesuffix("/files")
    machine.succeed(f"test -d {orphan}")

    # A set published in the last 24 hours is kept.
    machine.succeed("printf '%s\\n' test-token | /etc/proton-pass-test-second-apply")
    machine.succeed(f"test \"$(stat -c '%a' {second_link}/password)\" = 440")
    second_dir = machine.succeed(f"readlink -e {second_link}").strip().removesuffix("/files")
    output = machine.succeed("proton-pass-prune")
    assert f"keep {first}: used by /run/current-system" in output, output
    assert f"keep {second}: published less than 24 hours ago" in output, output
    assert f"keep {orphan}: no set uses it, but it changed less than 24 hours ago" in output, output
    machine.succeed(f"touch -h -d '2 days ago' {set_link} {second_link}")
    machine.succeed(f"touch -d '2 days ago' {orphan}")

    # A system profile generation keeps its set; --dry-run removes nothing.
    profiles = "/nix/var/nix/profiles"
    machine.succeed(f"mkdir -p {profiles}/system-profiles")
    machine.succeed(f"ln -s \"$(readlink -e /etc/proton-pass-test-second)\" {profiles}/system-42-link")
    output = machine.succeed("proton-pass-prune --dry-run")
    assert f"keep {first}: used by /run/current-system" in output, output
    assert f"keep {second}: used by {profiles}/system-42-link" in output, output
    assert f"would remove {orphan}: no set uses it" in output, output
    machine.succeed(f"test -d {orphan} && test -d {second_dir}")
    output = machine.succeed("proton-pass-prune")
    assert f"remove {orphan}: no set uses it" in output, output
    machine.succeed(f"test ! -e {orphan}")
    machine.succeed(f"test -f {second_link}/password && test -f {set_link}/password")
    machine.succeed(f"rm {profiles}/system-42-link")

    # A specialisation of a generation, and an older generation that records
    # no set ID but names the set in its units, also keep the set.
    machine.succeed(
        "mkdir -p /root/generations/special/specialisation /root/generations/legacy/etc/systemd/system",
        ": > /root/generations/special/proton-pass-set-id",
        "ln -s \"$(readlink -e /etc/proton-pass-test-second)\" /root/generations/special/specialisation/extra",
        "ln -s /etc/proton-pass-test-second/etc/systemd/system/proton-pass-secret-password.service /root/generations/legacy/etc/systemd/system/",
        f"ln -s /root/generations/special {profiles}/system-42-link",
        f"ln -s /root/generations/legacy {profiles}/system-profiles/legacy",
    )
    output = machine.succeed("proton-pass-prune --dry-run")
    assert f"keep {second}: used by {profiles}/system-42-link specialisation extra, {profiles}/system-profiles/legacy\n" in output, output
    machine.succeed(f"rm {profiles}/system-42-link {profiles}/system-profiles/legacy")

    # A generation that cannot be read stops the run before anything is removed.
    machine.succeed("mkdir -p /root/generations/unknown")
    for target in ["/nix/store/00000000000000000000000000000000-missing", "/root/generations/unknown"]:
        machine.succeed(f"ln -sfn {target} {profiles}/system-43-link")
        machine.succeed("! proton-pass-prune > /root/prune.out 2> /root/prune.err")
        machine.succeed("grep -q 'Nothing was removed' /root/prune.err")
        machine.succeed(f"test -f {second_link}/password && test -d {second_dir}")
    machine.succeed(f"rm {profiles}/system-43-link")

    # Once no generation uses it, the set is removed with its directory.
    # Other state in the base directory is neither removed nor reported.
    state = [f"{base}/.lock", f"{base}/pending-restarts", f"{base}/pending-restarts.new"]
    machine.succeed(f"touch {' '.join(state)} && touch -d '2 days ago' {' '.join(state)}")
    output = machine.succeed("proton-pass-prune --dry-run")
    assert f"would remove {second}: no generation uses it ({second_dir})" in output, output
    machine.succeed(f"test -f {second_link}/password")
    output = machine.succeed("proton-pass-prune")
    assert f"remove {second}: no generation uses it ({second_dir})" in output, output
    assert f"keep {first}: used by /run/current-system" in output, output
    machine.succeed(f"test ! -e {second_link} && test ! -L {second_link} && test ! -e {second_dir}")
    assert "pending-restarts" not in output and ".lock" not in output, output
    machine.succeed(f"test -f {' && test -f '.join(state)}")
    machine.succeed(f"test -f {set_link}/password")
    machine.succeed("systemctl restart consumer.service")

    # The pre-switch check waits for a prune that holds the lock, and then
    # sees the set that prune removed as missing. The issuer is signed out, so
    # a missing set makes the check fail.
    machine.succeed(
        f"flock {base}/.lock sh -c 'touch /run/held; while test ! -e /run/release; do sleep 0.1; done' >/dev/null 2>&1 &"
    )
    machine.wait_until_succeeds("test -e /run/held")
    machine.succeed(
        "(rc=0; /etc/proton-pass-test-check /run/current-system switch > /run/check.out 2>&1 || rc=$?; echo $rc > /run/check.rc) >/dev/null 2>&1 &"
    )
    machine.wait_until_succeeds("test -e /run/check.rc || pgrep -f 'bin/flock 9$'")
    machine.succeed("test ! -e /run/check.rc")
    machine.succeed(f"rm -r \"$(readlink -e {set_link}/..)\" {set_link} && touch /run/release")
    machine.wait_until_succeeds("test -e /run/check.rc")
    assert machine.succeed("cat /run/check.rc").strip() != "0"
    assert "sudo proton-pass-issuer login" in machine.succeed("cat /run/check.out"), machine.succeed("cat /run/check.out")
    machine.succeed("printf '%s\\n' test-token | /etc/proton-pass-test-apply")
    machine.succeed("/etc/proton-pass-test-check /run/current-system switch")
    machine.succeed("systemctl restart consumer.service")

    # A lock file that the check or prune has to create is private to root.
    # A user who could open it could hold the lock and block every switch.
    for command in ["/etc/proton-pass-test-check /run/current-system switch", "proton-pass-prune --dry-run"]:
        machine.succeed(f"rm {base}/.lock && {command}")
        assert machine.succeed(f"stat -c %a {base}/.lock").strip() == "600", command
  '';
}
