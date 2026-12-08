# The runtime binary, packaged once and consumed twice: by this flake for local
# builds and tests, and by nixpkgs once it is upstreamed.
#
# `src` is a required argument on purpose: `callPackage` would otherwise fill it
# from nixpkgs' own `src` package. The caller decides what enters the store —
# the flake passes a fileset, nixpkgs passes a fetched source.
{ lib, rustPlatform, src }:

rustPlatform.buildRustPackage {
  pname = "proton-pass-nix";
  version = "0.1.0";

  inherit src;

  cargoLock.lockFile = src + "/Cargo.lock";

  meta = {
    description = "Deployment-time Proton Pass secrets for NixOS";
    homepage = "https://github.com/alecrim-projects/proton-pass-nix";
    license = lib.licenses.mit;
    platforms = lib.platforms.unix;
    mainProgram = "proton-pass-nix";
  };
}
