# The no-regex lint as a derivation. It fails the build when a banned call site
# exists outside the migration backlog, when a backlog file has become clean, or
# — with `release = true` — when anything at all remains.
#
# `src` is the repository root. The source set is the whole tree minus the four
# paths that are not repository content, so a new top-level file or directory —
# a root Dockerfile, a build script, a tool configuration, a lock file — is
# scanned by default instead of having to be listed. `tests/no-regex.sh` skips
# the same four paths when it walks a tree directly, so a local run and the
# build read the same files.
{ pkgs, src, release ? false }:

let
  inherit (pkgs) lib;

  # Paths that are never repository content. Kept in sync with the checker's
  # own walk in tests/no-regex.sh.
  notContent = lib.fileset.unions (map
    (name: lib.fileset.maybeMissing (src + "/${name}"))
    [
      ".git"
      ".codegraph"
      "target"
      ".direnv"
      ".aws"
      ".agents"
      ".codex"
      "__pycache__"
      ".pytest_cache"
    ]);

  # Gitignored local artefacts and credential files (.gitignore). These must
  # never reach /nix/store through a local run (mode 0444, world-readable)
  # and must not be scanned. A new top-level file that is none of these is
  # still scanned by default.
  isArtefact = name:
    name == ".DS_Store"
    || name == "result"
    || lib.hasPrefix "result-" name
    || (name == ".env" || (lib.hasPrefix ".env." name && name != ".env.example" && name != ".env.sample"))
    || lib.hasSuffix ".token" name
    || lib.hasSuffix ".pat" name
    || lib.hasSuffix "~" name
    || lib.hasSuffix ".swp" name
    || lib.hasSuffix ".swo" name;

  tree = lib.fileset.toSource {
    root = src;
    fileset = lib.fileset.intersection
      (lib.fileset.difference src notContent)
      (lib.fileset.fileFilter (file:
        file.type == "regular" && !isArtefact file.name) src);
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
