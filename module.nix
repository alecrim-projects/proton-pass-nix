{ config, lib, options, pkgs, ... }:

let
  cfg = config.services.proton-pass-secrets;
  inherit (lib) escapeShellArg mapAttrsToList mkEnableOption mkIf mkOption types;
  base = "/var/lib/proton-pass-secrets";
  validName = name: builtins.match "[a-zA-Z0-9][a-zA-Z0-9_.-]{0,79}" name != null;
  files = lib.filterAttrs (name: _: validName name) cfg.files;

  # Raise the format to render every existing set again under new checks.
  setId = builtins.hashString "sha256" (builtins.toJSON {
    format = 2;
    files = lib.mapAttrs (_: file: {
      inherit (file) template owner group mode multiline;
    }) files;
  });

  # pass-cli inject matches `{{\s*pass://[^}]+\s*}}`, which can span lines. A
  # placeholder that swallows a template LF could hide an LF in its value from
  # the renderer's count, so each span from `{{` to the next `}}` that names a
  # reference must stay on one line.
  lineBreakProblem = name: file:
    let
      option = "services.proton-pass-secrets.files.${name}";
      parts = lib.splitString "{{" file.template;
      spans = lib.genList (i: builtins.head (lib.splitString "}}"
        (lib.concatStringsSep "{{" (lib.drop (i + 1) parts)))) (builtins.length parts - 1);
    in
    if file.multiline then null
    else if lib.hasInfix "\r" file.template then
      "${option}.template contains a carriage return. Remove it, or set ${option}.multiline = true if the file is meant to hold multi-line values."
    else if lib.any (span: lib.hasInfix "\n" span && lib.hasInfix "pass://" span) spans then
      "${option}.template has a {{ pass://... }} placeholder that spans lines. Put each placeholder on a single line, or set ${option}.multiline = true if the file is meant to hold multi-line values."
    else null;
  secretSet = "${base}/sets/${setId}";
  manifest = pkgs.writeText "proton-pass-manifest" setId;
  pending = "${base}/pending-restarts";
  systemctl = "${config.systemd.package}/bin/systemctl";

  render = pkgs.writeShellApplication {
    name = "proton-pass-render";
    runtimeInputs = [ pkgs.coreutils pkgs.gnutar ];
    text = ''
      umask 077
      work="$(mktemp -d /dev/shm/proton-pass-render.XXXXXXXX)"
      trap 'rm -rf -- "$work"' EXIT
      mkdir "$work/files"
      export PROTON_PASS_KEY_PROVIDER=fs
      export PROTON_PASS_SESSION_DIR="$work/session"
      export HOME="$work"
      export XDG_DATA_HOME="$work/data"
      export XDG_CONFIG_HOME="$work/config"
      export XDG_CACHE_HOME="$work/cache"
      token="$(cat)"
      if [[ -z "$token" ]]; then
        echo "Supply a Proton Pass token on standard input" >&2
        exit 1
      fi
      if ! PROTON_PASS_PERSONAL_ACCESS_TOKEN="$token" ${cfg.package}/bin/pass-cli login </dev/null >/dev/null 2>&1; then
        echo "Proton Pass token login failed" >&2
        exit 1
      fi
      unset token
      ${lib.concatStringsSep "\n" (mapAttrsToList (name: file:
        let
          template = pkgs.writeText "proton-pass-template-${name}" file.template;
          problem = lineBreakProblem name file;
          lineFeeds = builtins.length (lib.splitString "\n" file.template) - 1;
        in lib.throwIf (problem != null) problem ''
          if ! ${cfg.package}/bin/pass-cli inject --in-file ${escapeShellArg (toString template)} --out-file "$work/files/"${escapeShellArg name} --file-mode 0600 </dev/null >/dev/null 2>&1; then
            echo ${escapeShellArg "Proton Pass rendering failed for ${name}"} >&2
            exit 1
          fi
          ${lib.optionalString (!file.multiline) ''
            # The template has no CR and no placeholder spanning lines, so any
            # extra LF or any CR came from a vault value.
            breaks="$(tr -cd '\n\r' < "$work/files/"${escapeShellArg name} | wc -c)"
            if [[ "$breaks" != ${toString lineFeeds} ]]; then
              echo ${escapeShellArg "A Proton Pass value rendered into ${name} contains a line break (LF or CR). Remove it from the vault item, or set services.proton-pass-secrets.files.${name}.multiline = true if the value is meant to span lines."} >&2
              exit 1
            fi
          ''}
        '') files)}
      tar -C "$work/files" -cf - -- ${lib.escapeShellArgs (builtins.attrNames files)}
    '';
  };

  install = pkgs.writeShellApplication {
    name = "proton-pass-install";
    runtimeInputs = [ pkgs.coreutils pkgs.diffutils pkgs.gnutar pkgs.util-linux ];
    text = ''
      report_changes=0
      if [[ $# == 1 && "$1" == --report-changes ]]; then
        report_changes=1
      elif [[ $# != 0 ]]; then
        echo "Usage: proton-pass-install [--report-changes]" >&2
        exit 2
      fi
      umask 077
      install -d -m 0711 -- ${base} ${base}/sets
      exec 9>${base}/.lock
      flock 9
      work="$(mktemp -d ${base}/.deploy.XXXXXXXX)"
      mkdir "$work/files"
      touch "$work/affected"
      published=0
      cleanup() {
        rm -f -- "$work/archive" "$work/current" "$work/affected"
        if [[ "$published" == 0 ]]; then
          rm -rf -- "$work"
        fi
      }
      trap cleanup EXIT
      cat > "$work/archive"
      # Validate every member and the end of the archive before publishing.
      tar --warning=missing-zero-blocks -tf "$work/archive" > "$work/members" 2> "$work/errors"
      if [[ -s "$work/errors" ]] || ! cmp -s "$work/members" ${pkgs.writeText "proton-pass-members" (
        lib.concatMapStrings (name: name + "\n") (builtins.attrNames files)
      )}; then
        echo "Unexpected or incomplete Proton Pass deployment archive" >&2
        exit 1
      fi
      ${lib.concatStringsSep "\n" (mapAttrsToList (name: file: ''
        output="$work/files/"${escapeShellArg name}
        tar -xOf "$work/archive" -- ${escapeShellArg name} > "$output"
        chown -- ${escapeShellArg "${file.owner}:${file.group}"} "$output"
        chmod -- ${escapeShellArg file.mode} "$output"
        ${lib.optionalString (file.services != [ ]) ''
          if [[ "$report_changes" == 1 ]] && ! cmp -s -- "$output" ${escapeShellArg file.path}; then
            printf '%s\n' ${lib.escapeShellArgs (map (service: "${service}.service") file.services)} >> "$work/affected"
          fi
        ''}
      '') files)}
      cat ${manifest} > "$work/files/.manifest"
      rm -f -- "$work/archive" "$work/members" "$work/errors"
      previous="$(readlink ${secretSet} || true)"
      ln -s -- "$work/files" "$work/current"
      chmod 0711 "$work/files"
      chmod 0711 "$work"
      if [[ "$report_changes" == 1 && -s "$work/affected" ]]; then
        # Record restarts before publishing, so an interrupted rotation can
        # cause a spare restart but never a missed one.
        {
          if [[ -e ${pending} ]]; then
            cat -- ${pending}
          fi
          cat -- "$work/affected"
        } | LC_ALL=C sort -u > ${pending}.new
        sync -- ${pending}.new
        mv -fT -- ${pending}.new ${pending}
        sync -- ${base}
      fi
      mv -fT -- "$work/current" ${secretSet}
      published=1
      if [[ "$previous" =~ ^${base}/\.deploy\.[a-zA-Z0-9]{8}/files$ ]]; then
        rm -rf -- "${"$"}{previous%/files}"
      fi
      if [[ "$report_changes" == 1 ]]; then
        LC_ALL=C sort -u "$work/affected"
      fi
    '';
  };

  restartPending = pkgs.writeShellApplication {
    name = "proton-pass-restart-pending";
    runtimeInputs = [ pkgs.coreutils pkgs.util-linux ];
    text = ''
      if [[ $# != 0 ]]; then
        echo "Usage: proton-pass-restart-pending" >&2
        exit 2
      fi
      umask 077
      if [[ ! -d ${base} ]]; then
        exit 0
      fi
      exec 9>${base}/.lock
      flock 9
      if [[ ! -e ${pending} ]]; then
        exit 0
      fi
      units=()
      while IFS= read -r unit || [[ -n "$unit" ]]; do
        if [[ ! "$unit" =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.@:-]*\.service$ ]]; then
          echo ${escapeShellArg "Invalid entry in ${pending}. Inspect the file, then remove it."} >&2
          exit 1
        fi
        units+=("$unit")
      done < ${pending}
      remaining=()
      for unit in "${"$"}{units[@]}"; do
        if ! state="$(${systemctl} show -p ActiveState --value -- "$unit" </dev/null)"; then
          remaining+=("$unit")
          continue
        fi
        # A stopped, failed or undefined unit holds no credential, and starts
        # later read the files that are already published.
        if [[ "$state" == inactive || "$state" == failed ]]; then
          continue
        fi
        if ! ${systemctl} try-restart -- "$unit" </dev/null; then
          remaining+=("$unit")
        fi
      done
      if [[ "${"$"}{#remaining[@]}" == 0 ]]; then
        rm -f -- ${pending}
        sync -- ${base}
        exit 0
      fi
      printf '%s\n' "${"$"}{remaining[@]}" > ${pending}.new
      sync -- ${pending}.new
      mv -fT -- ${pending}.new ${pending}
      sync -- ${base}
      printf 'Could not restart these services, which may still use the previous secrets: %s\n' "${"$"}{remaining[*]}" >&2
      exit 1
    '';
  };

  installed = "${pkgs.diffutils}/bin/cmp -s ${manifest} ${secretSet}/.manifest " + lib.concatStrings
    (mapAttrsToList (name: _: "&& test -f " + escapeShellArg "${secretSet}/${name}" + " ") files);

  apply = pkgs.writeShellApplication {
    name = "proton-pass-apply";
    runtimeInputs = [ pkgs.coreutils pkgs.diffutils ];
    text = ''
      umask 077
      archive="$(mktemp /dev/shm/proton-pass-apply.XXXXXXXX)"
      trap 'rm -f -- "$archive"' EXIT
      ${render}/bin/proton-pass-render > "$archive"
      affected="$(${install}/bin/proton-pass-install "$@" < "$archive")"
      if ! ( ${installed} ); then
        echo "Could not verify the installed Proton Pass secret files" >&2
        exit 1
      fi
      if [[ -n "$affected" ]]; then
        printf '%s\n' "$affected"
      fi
    '';
  };

  grants = pkgs.writeText "proton-pass-grants" (lib.concatMapStrings
    (reference: builtins.elemAt reference 0 + "\t" + builtins.elemAt reference 1 + "\n")
    (lib.unique (lib.concatLists (mapAttrsToList (_: file:
      lib.filter (reference: reference != null) (map (part:
        builtins.match "[[:space:]]*pass://([^/{}[:cntrl:]]+)/([^/{}[:cntrl:]]+)/[^{}]+"
          (builtins.head (lib.splitString "}}" part))
      ) (lib.drop 1 (lib.splitString "{{" file.template)))
    ) files))));

  issuer = pkgs.writeShellScript "proton-pass-local-issuer" ''
    umask 077
    unset PROTON_PASS_PERSONAL_ACCESS_TOKEN
    export PROTON_PASS_KEY_PROVIDER=fs
    export PROTON_PASS_SESSION_DIR="$HOME/.local/share/proton-pass-nix/issuer"
    exec ${cfg.package}/bin/pass-cli "$@"
  '';

  # Runs as root. runuser keeps most of the caller's environment and its
  # working directory, so replace them before changing UID.
  issuerCli = pkgs.writeShellScript "proton-pass-issuer-cli" ''
    set -euo pipefail
    if ! entry="$(${pkgs.getent}/bin/getent passwd ${escapeShellArg cfg.vaultUser})"; then
      echo ${escapeShellArg "The Proton Pass issuer account ${cfg.vaultUser} does not exist"} >&2
      exit 1
    fi
    IFS=: read -r _ _ _ _ _ home _ <<< "$entry"
    if [[ "$home" != /* ]]; then
      echo ${escapeShellArg "The Proton Pass issuer account ${cfg.vaultUser} has no absolute home directory"} >&2
      exit 1
    fi
    # Keep only what the CLI needs; anything running as the issuer can read
    # the rest from /proc. Remove the others by name, so no value reaches a
    # command line, and read the names from the environment itself, because
    # names that are not shell identifiers still reach child processes.
    drop=()
    while IFS= read -r -d "" variable; do
      name="''${variable%%=*}"
      case "$name" in
        PATH|TERM|LANG|LC_*|LOCALE_ARCHIVE|SSL_CERT_FILE|SSL_CERT_DIR|NIX_SSL_CERT_FILE) ;;
        http_proxy|https_proxy|all_proxy|no_proxy) ;;
        HTTP_PROXY|HTTPS_PROXY|ALL_PROXY|NO_PROXY) ;;
        "") ;;
        *) drop+=(-u "$name") ;;
      esac
    done < <(${pkgs.coreutils}/bin/env -0)
    cd /
    exec ${pkgs.coreutils}/bin/env "''${drop[@]}" HOME="$home" \
      ${pkgs.util-linux}/bin/runuser -u ${escapeShellArg cfg.vaultUser} -- ${issuer} "$@"
  '';

  # Exactly these subcommands: arbitrary arguments would hand out the
  # issuer's whole Proton Pass authority to whoever may run the helper.
  issuerHelper = pkgs.writeShellApplication {
    name = "proton-pass-issuer";
    text = ''
      if [[ $# != 1 || ! "$1" =~ ^(login|logout|info)$ ]]; then
        echo "Usage: proton-pass-issuer {login|logout|info}" >&2
        exit 2
      fi
      if [[ "$EUID" != 0 ]]; then
        echo "Run proton-pass-issuer as root, for example with sudo" >&2
        exit 1
      fi
      exec ${issuerCli} "$1"
    '';
  };

  fetchForSwitch = pkgs.writeShellApplication {
    name = "proton-pass-fetch-for-switch";
    runtimeInputs = [ pkgs.coreutils ];
    text = ''
      ${builtins.readFile ./bin/proton-pass-issuance.sh}

      if [[ ! -s ${grants} ]]; then
        echo "No Proton Pass item references found in the secret templates" >&2
        exit 1
      fi
      if ! ${issuerCli} info </dev/null >/dev/null 2>&1; then
        echo "The configured Proton Pass issuer has no usable session. Sign in with 'sudo proton-pass-issuer login' on this host before switching." >&2
        exit 1
      fi
      with_proton_pat ${issuerCli} ${grants} ${escapeShellArg config.networking.hostName} ${apply}/bin/proton-pass-apply
    '';
  };

  provider = name: file: lib.nameValuePair "proton-pass-secret-${name}" {
    description = "Check deployed Proton Pass secret file ${name}";
    requiredBy = map (service: "${service}.service") file.services;
    before = map (service: "${service}.service") file.services;
    serviceConfig = {
      Type = "oneshot";
      ExecStart = "${pkgs.coreutils}/bin/test -f ${file.path}";
    };
  };
in {
  options.services.proton-pass-secrets = {
    enable = mkEnableOption "deployment-time secret files backed by Proton Pass";

    package = mkOption {
      type = types.package;
      default = pkgs.proton-pass-cli or (pkgs.callPackage ./pass-cli.nix { });
      defaultText = lib.literalExpression "pkgs.proton-pass-cli or a pinned Proton release";
      description = "Proton Pass CLI package used by the deployment renderer.";
    };

    vaultUser = mkOption {
      type = types.nullOr (types.strMatching "[a-zA-Z_][a-zA-Z0-9_-]*");
      default = null;
      example = "deploy";
      description = ''
        Existing local account whose dedicated Proton Pass session can issue
        temporary tokens for a native NixOS switch. Use a dedicated system
        account with a private home; sign it in with
        `sudo proton-pass-issuer login`.
      '';
    };

    files = mkOption {
      default = { };
      type = types.attrsOf (types.submodule ({ name, ... }: {
        options = {
          template = mkOption {
            type = types.lines;
            example = "{{ pass://Production/Database/password }}";
            description = "Store-visible template containing Proton Pass references and public text.";
          };
          owner = mkOption {
            type = types.strMatching "[a-zA-Z0-9_][a-zA-Z0-9_.-]*";
            default = "root";
            description = "Owner of the installed file.";
          };
          group = mkOption {
            type = types.strMatching "[a-zA-Z0-9_][a-zA-Z0-9_.-]*";
            default = "root";
            description = "Group of the installed file.";
          };
          mode = mkOption {
            type = types.enum [ "0400" "0440" "0600" "0640" ];
            default = "0400";
            description = "Permissions of the installed file.";
          };
          multiline = mkOption {
            type = types.bool;
            default = false;
            description = ''
              Whether Proton Pass values may contain LF or CR. When false,
              evaluation rejects a template containing a carriage return or a
              placeholder that spans lines, and rendering fails if a value
              contains LF or CR. Other line separators a consumer's format may
              recognise, such as U+2028 in YAML, are not checked, nor is the
              value checked against the format's quoting or escapes. Enable it
              for values meant to span lines, such as private keys.
            '';
          };
          services = mkOption {
            type = types.listOf (types.strMatching "[a-zA-Z0-9_][a-zA-Z0-9_.@:-]*");
            default = [ ];
            description = "Names of consumer systemd services without the .service suffix. Rotation restarts active consumers when this file changes.";
          };
          path = mkOption {
            type = types.str;
            readOnly = true;
            default = "${secretSet}/${name}";
            description = "Persistent path of the installed file.";
          };
        };
      }));
      description = "Files rendered from Proton Pass during deployment.";
    };
  };

  imports = [
    (lib.mkRemovedOptionModule
      [ "services" "proton-pass-secrets" "switchTokenFile" ]
      "Use proton-pass-deploy switch to issue a temporary token and install the secrets before switching.")
  ];

  config = lib.mkMerge [
    (mkIf cfg.enable {
      warnings = lib.optionals (cfg.vaultUser != null) (
        lib.optional (cfg.vaultUser == "root")
          "services.proton-pass-secrets.vaultUser is root, so the Proton Pass session is open to everything that runs as root. Use a dedicated system account as described in the proton-pass-nix README."
        ++ lib.optional (config.users.users.${cfg.vaultUser}.isNormalUser or false)
          "services.proton-pass-secrets.vaultUser names the normal user ${cfg.vaultUser}, so every program that user runs can take over the Proton Pass session. Use a dedicated system account as described in the proton-pass-nix README."
      );
      environment.systemPackages = lib.optional (cfg.vaultUser != null) issuerHelper;
    })
    (mkIf (cfg.enable && cfg.files != { }) (lib.mkMerge [ {
    assertions = [{
      assertion = builtins.attrNames files == builtins.attrNames cfg.files;
      message = "Proton Pass secret names must start with an ASCII letter or digit and contain at most 80 letters, digits, dots, underscores or hyphens.";
    } {
      assertion = cfg.vaultUser == null || options.system ? preSwitchChecks;
      message = "services.proton-pass-secrets.vaultUser requires NixOS system.preSwitchChecks support.";
    }] ++ mapAttrsToList (name: file: {
      assertion = lineBreakProblem name file == null;
      message = toString (lineBreakProblem name file);
    }) files;
    system.build.protonPassRender = render;
    system.build.protonPassInstall = install;
    system.build.protonPassSecrets = pkgs.linkFarm "proton-pass-secrets" [
      { name = "renderer"; path = render; }
      { name = "installer"; path = install; }
      { name = "apply"; path = apply; }
      { name = "restart"; path = restartPending; }
      { name = "cli"; path = cfg.package; }
      { name = "grants"; path = grants; }
      { name = "installed-path"; path = pkgs.writeText "proton-pass-installed-path" secretSet; }
    ];
    system.build.protonPassDeployment = pkgs.linkFarm "proton-pass-deployment" [
      { name = "secrets"; path = config.system.build.protonPassSecrets; }
      { name = "system"; path = config.system.build.toplevel; }
    ];
    systemd.services = builtins.listToAttrs (mapAttrsToList provider files);
    environment.systemPackages = [ restartPending ];
  } (lib.optionalAttrs (options.system ? preSwitchChecks) {
    system.preSwitchChecks.proton-pass-secrets = ''
      if [[ "$2" == switch || "$2" == boot ]] && ! ( ${installed} ); then
        ${if cfg.vaultUser == null then ''
          echo "Install this generation's Proton Pass secrets with proton-pass-deploy switch before switching" >&2
          exit 1
        '' else ''
          ${fetchForSwitch}/bin/proton-pass-fetch-for-switch
        ''}
      fi
    '';
  }) ]))
  ];
}
