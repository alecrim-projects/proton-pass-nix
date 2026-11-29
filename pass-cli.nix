# Release URLs and hashes match the Proton Pass CLI 2.5.1 package in nixpkgs.
{ lib, stdenv, fetchurl, autoPatchelfHook, makeWrapper, keyutils }:

let
  version = "2.5.1";
  releases = {
    x86_64-linux = {
      asset = "pass-cli-linux-x86_64";
      hash = "sha256-QOJ2ReBIX18NuSi4FGnRxafIlooWKVbpQAaUdiRMArE=";
    };
    aarch64-linux = {
      asset = "pass-cli-linux-aarch64";
      hash = "sha256-AwQsitcLIfodqDTy5OdEhHEKs/BXVK8QxQNazfaPPIc=";
    };
  };
  release = releases.${stdenv.hostPlatform.system};
in
stdenv.mkDerivation {
  pname = "proton-pass-cli";
  inherit version;

  src = fetchurl {
    url = "https://proton.me/download/pass-cli/${version}/${release.asset}";
    inherit (release) hash;
  };

  nativeBuildInputs = [ autoPatchelfHook makeWrapper ];
  buildInputs = [ keyutils stdenv.cc.cc.lib ];
  dontUnpack = true;

  installPhase = ''
    runHook preInstall
    install -Dm755 "$src" "$out/bin/pass-cli"
    wrapProgram "$out/bin/pass-cli" --set PROTON_PASS_NO_UPDATE_CHECK 1
    runHook postInstall
  '';

  meta = {
    description = "Proton Pass command-line client";
    homepage = "https://github.com/protonpass/pass-cli";
    license = lib.licenses.gpl3Plus;
    platforms = builtins.attrNames releases;
    mainProgram = "pass-cli";
  };
}
