{ pkgs }:

let
  host = import (pkgs.path + "/nixos/lib/eval-config.nix") {
    system = pkgs.stdenv.hostPlatform.system;
    modules = [
      ../module.nix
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
host.config.system.build.protonPassSecrets
