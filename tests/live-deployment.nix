{ pkgs }:

let
  host = import (pkgs.path + "/nixos/lib/eval-config.nix") {
    system = null;
    modules = [
      ../module.nix
      (pkgs.path + "/nixos/modules/misc/nixpkgs/read-only.nix")
      {
        # Exercise the module default on a package set without the CLI.
        nixpkgs.pkgs = builtins.removeAttrs pkgs [ "proton-pass-cli" ];
        system.stateVersion = "26.05";
        services.proton-pass-secrets = {
          enable = true;
          files.demo.template = "{{ pass://nix-ci/demo-item/password }}";
        };
      }
    ];
  };
in
assert host.config.services.proton-pass-secrets.package.drvPath
  == (pkgs.callPackage ../pass-cli.nix { }).drvPath;
host.config.system.build.protonPassSecrets
