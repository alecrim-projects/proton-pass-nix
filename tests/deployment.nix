# The test machine is a QEMU virtual machine by default. With `container`, it
# is a systemd-nspawn container, which runs on hosts without KVM.
{ pkgs, container ? false }:

pkgs.testers.runNixOSTest {
  name = "proton-pass-deployment";

  ${if container then "containers" else "nodes"}.machine = { config, pkgs, ... }:
    let
      mockCli = pkgs.writeShellApplication {
        name = "pass-cli";
        runtimeInputs = [ pkgs.coreutils ];
        text = ''
          case "$1" in
            info)
              test -f "$HOME/issuer-authenticated"
              ;;
            pat)
              test -f "$HOME/issuer-authenticated"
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
              [[ "$#" == 1 && "$PROTON_PASS_PERSONAL_ACCESS_TOKEN" =~ ^(test-token|rotated-token|reject-injection|pst_fixture::key)$ ]]
              printf '%s\n' "$PROTON_PASS_PERSONAL_ACCESS_TOKEN" > "$PROTON_PASS_SESSION_DIR"
              ;;
            inject)
              [[ "$#" == 7 && "$2" == --in-file && "$4" == --out-file && "$6" == --file-mode ]]
              [[ "$7" == 0600 && -z "${"$"}{PROTON_PASS_PERSONAL_ACCESS_TOKEN:-}" ]]
              [[ "$(cat "$3")" == '{{ pass://Test/Service/password }}' ]]
              case "$(cat "$PROTON_PASS_SESSION_DIR")" in
                test-token|pst_fixture::key) printf '%s\n' example > "$5" ;;
                rotated-token) printf '%s\n' updated > "$5" ;;
                *) exit 1 ;;
              esac
              ;;
            *) exit 1 ;;
          esac
        '';
      };
      secret = config.services.proton-pass-secrets.files.password;
    in {
      imports = [ ../module.nix ];
      services.proton-pass-secrets = {
        enable = true;
        package = mockCli;
        vaultUser = "issuer";
        files.password = {
          template = "{{ pass://Test/Service/password }}";
          services = [ "consumer" "idle-consumer" ];
        };
      };

      users.users.issuer = {
        isNormalUser = true;
        createHome = true;
      };
      environment.etc."proton-pass-test-path".text = secret.path;
      environment.etc."proton-pass-test-check".source = config.system.preSwitchChecksScript;
      environment.etc."proton-pass-test-apply".source =
        "${config.system.build.protonPassSecrets}/apply/bin/proton-pass-apply";
      environment.etc."proton-pass-test-grants".source =
        "${config.system.build.protonPassSecrets}/grants";
      environment.systemPackages = [
        config.system.build.protonPassRender
        config.system.build.protonPassInstall
      ];
      systemd.services.idle-consumer.serviceConfig.ExecStart = "${pkgs.coreutils}/bin/true";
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
    machine.fail("printf '%s\\n' invalid | /etc/proton-pass-test-apply")
    machine.succeed("runuser -u issuer -- touch /home/issuer/issuer-authenticated")
    machine.succeed("/etc/proton-pass-test-check /run/current-system switch")
    machine.succeed("test -f /home/issuer/revoked && test ! -e /home/issuer/issued")
    machine.succeed("rm /home/issuer/issuer-authenticated")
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
    machine.fail("head -c 1024 /run/test.tar | proton-pass-install")
    assert machine.succeed("readlink \"$(dirname \"$(cat /etc/proton-pass-test-path)\")\"") == before
    machine.succeed("proton-pass-install < /run/test.tar")
    assert machine.succeed("readlink \"$(dirname \"$(cat /etc/proton-pass-test-path)\")\"") != before
    unchanged = machine.succeed("printf '%s\\n' test-token | /etc/proton-pass-test-apply --report-changes")
    assert unchanged == ""
    invocation = machine.succeed("systemctl show -p InvocationID --value consumer")
    affected = machine.succeed("printf '%s\\n' rotated-token | /etc/proton-pass-test-apply --report-changes")
    assert affected.splitlines() == ["consumer.service", "idle-consumer.service"]
    machine.succeed("systemctl try-restart -- consumer.service idle-consumer.service")
    assert machine.succeed("systemctl show -p InvocationID --value consumer") != invocation
    machine.fail("systemctl is-active --quiet idle-consumer.service")
    boot_id = machine.succeed("cat /proc/sys/kernel/random/boot_id")
    machine.shutdown()
    ${pkgs.lib.optionalString container ''
      # The nixpkgs container driver keeps the stopped container's leader PID.
      vars(machine).pop("get_systemd_process", None)
      setattr(machine, "_notify_ready", False)
      setattr(machine, "_notify_leader_pid", None)
    ''}
    machine.start()
    machine.wait_for_unit("multi-user.target")
    assert machine.succeed("cat /proc/sys/kernel/random/boot_id") != boot_id
    machine.succeed("systemctl start consumer.service")
  '';
}
