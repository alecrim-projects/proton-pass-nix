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
    };
}
