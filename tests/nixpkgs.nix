# The NixOS 26.11 revision that CI and local test runs build against.
# Update the revision and its hash together.
{ system ? builtins.currentSystem }:

import (builtins.fetchTarball {
  url = "https://github.com/NixOS/nixpkgs/archive/ddb397fda8b255035d717e1d2b9170f57a8edfc7.tar.gz";
  sha256 = "sha256-G8xrdE/SekvMGFcFUBT6yRhWtfuewfq9tCb70HiSy3k=";
}) {
  inherit system;
  config = { };
  overlays = [ ];
}
