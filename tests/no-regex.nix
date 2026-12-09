# The no-regex lint as a derivation. It fails the build when a banned call site
# exists outside the migration backlog, when a backlog file has become clean, or
# — with `release = true` — when anything at all remains.
#
# `src` is the repository root; the fileset keeps everything else, including a
# local index directory, out of the store.
{ pkgs, src, release ? false }:

let
  inherit (pkgs) lib;

  tree = lib.fileset.toSource {
    root = src;
    fileset = lib.fileset.unions (map
      (path: lib.fileset.maybeMissing (src + "/${path}"))
      [
        "AGENTS.md"
        "README.md"
        "Cargo.toml"
        "Cargo.lock"
        "flake.nix"
        "module.nix"
        "package.nix"
        "pass-cli.nix"
        "src"
        "lib"
        "nix"
        "tests"
        "runner"
        "bin"
        "docs"
        ".github"
      ]);
  };
in
pkgs.runCommand "proton-pass-no-regex" { } ''
  rc=0
  ${pkgs.bash}/bin/bash ${./no-regex.sh} ${tree} ${if release then "--release" else ""} > report.txt 2>&1 || rc=$?
  cat report.txt
  if [ "$rc" != 0 ]; then
    exit 1
  fi
  cp report.txt $out
''
