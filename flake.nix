{
  description = "Deployment-time Proton Pass secrets for NixOS";

  outputs = { self }:
    let
      deploy = {
        type = "app";
        program = "${self.outPath}/bin/proton-pass-deploy";
        meta.description = "Deploy a NixOS generation with its Proton Pass secrets";
      };
    in {
      apps.x86_64-linux.deploy = deploy;
      apps.aarch64-linux.deploy = deploy;
      nixosModules.default = import ./module.nix;
      lib.integrationTest = pkgs: import ./tests/deployment.nix { inherit pkgs; };
      lib.containerIntegrationTest = pkgs: import ./tests/deployment.nix {
        inherit pkgs;
        container = true;
      };
      lib.recordTest = pkgs: import ./tests/record.nix { inherit pkgs; };
      lib.containerRecordTest = pkgs: import ./tests/record.nix {
        inherit pkgs;
        container = true;
      };
      lib.isolationTest = pkgs: import ./tests/isolation.nix { inherit pkgs; };
      lib.containerIsolationTest = pkgs: import ./tests/isolation.nix {
        inherit pkgs;
        container = true;
      };
      lib.protonPassNix = pkgs: pkgs.callPackage ./package.nix {
        src = pkgs.lib.fileset.toSource {
          root = ./.;
          fileset = pkgs.lib.fileset.unions [
            ./Cargo.toml
            ./Cargo.lock
            ./src
          ];
        };
      };
      lib.noRegexCheck = pkgs: src: import ./tests/no-regex.nix { inherit pkgs src; };
    };
}
