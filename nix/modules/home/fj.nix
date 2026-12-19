{self}: {
  config,
  lib,
  pkgs,
  ...
}: let
  inherit (lib) mkEnableOption mkIf mkOption types;
  cfg = config.nix-provenance.fj;
  completionPackage = self.packages.${pkgs.stdenv.hostPlatform.system}.forgejo-cli-nushell-completion;
  fjExecutable = lib.escapeShellArg (lib.getExe' cfg.package "fj");
  tokenOptions = {
    enable = mkEnableOption "automatic Forgejo application-token registration";

    host = mkOption {
      type = types.str;
      default = "codefloe.com";
      description = "Forgejo host for the application token.";
    };

    username = mkOption {
      type = types.str;
      default = "can";
      description = "Deprecated compatibility option ignored by forgejo-cli 0.6, which derives the user from the token.";
    };

    tokenFile = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Transient agenix runtime path containing the application token.";
    };
  };
  tokenSubmodule = types.submodule ({...}: {options = tokenOptions;});
  enabledTokens =
    (lib.optionalAttrs cfg.applicationToken.enable {default = cfg.applicationToken;})
    // lib.filterAttrs (_: tokenCfg: tokenCfg.enable) cfg.applicationTokens;
  tokenUnits =
    lib.mapAttrs' (name: tokenCfg: let
      unitName =
        if name == "default"
        then "nix-provenance-fj-application-token"
        else "nix-provenance-fj-application-token-${name}";
      tokenFile = tokenCfg.tokenFile or "";
      tokenFileShell = let
        runtimePrefix = "\${XDG_RUNTIME_DIR}";
      in
        if lib.hasPrefix runtimePrefix tokenFile
        then "\"$XDG_RUNTIME_DIR\"${lib.escapeShellArg (lib.removePrefix runtimePrefix tokenFile)}"
        else lib.escapeShellArg tokenFile;
      script = pkgs.writeShellApplication {
        name = unitName;
        runtimeInputs = [pkgs.coreutils pkgs.util-linux];
        text = ''
          token_file=${tokenFileShell}
          test -s "$token_file" || {
            echo "fj: application token file is missing or empty: $token_file" >&2
            exit 1
          }

          exec 9>"''${XDG_RUNTIME_DIR:?}/nix-provenance-fj-auth.lock"
          flock 9

          ${fjExecutable} -H ${lib.escapeShellArg tokenCfg.host} auth logout ${lib.escapeShellArg tokenCfg.host} || true
          ${fjExecutable} -H ${lib.escapeShellArg tokenCfg.host} auth add-token < "$token_file"
        '';
      };
    in
      lib.nameValuePair unitName {
        Unit = {
          Description = "Register the ${tokenCfg.host} Forgejo application token with fj";
          Wants = ["agenix.service"];
          After = ["agenix.service"];
        };
        Service = {
          Type = "oneshot";
          ExecStart = lib.getExe script;
        };
        Install.WantedBy = ["default.target"];
      })
    enabledTokens;
  tokenPaths =
    lib.mapAttrs' (name: tokenCfg: let
      unitName =
        if name == "default"
        then "nix-provenance-fj-application-token"
        else "nix-provenance-fj-application-token-${name}";
      tokenFile = tokenCfg.tokenFile or "";
    in
      lib.nameValuePair unitName {
        Unit = {
          Description = "Watch the ${tokenCfg.host} fj application token";
          # No agenix ordering: path units sit before paths.target, and
          # agenix.service is after basic.target, so After= here is a cycle
          # that drops this unit. The triggered service keeps the ordering.
        };
        Path.PathChanged = builtins.replaceStrings ["\${XDG_RUNTIME_DIR}"] ["%t"] tokenFile;
        Install.WantedBy = ["default.target"];
      })
    enabledTokens;
  tokenAssertions =
    lib.mapAttrsToList (name: tokenCfg: {
      assertion = tokenCfg.tokenFile != null;
      message = "nix-provenance.fj application token '${name}' requires tokenFile.";
    })
    enabledTokens;
in {
  options.nix-provenance.fj = {
    enable = mkEnableOption "fj, the Forgejo command-line client";

    package = mkOption {
      type = types.package;
      default = pkgs.forgejo-cli;
      defaultText = lib.literalMD "pkgs.forgejo-cli";
      description = "The Forgejo CLI package to install.";
    };

    applicationToken = mkOption {
      type = tokenSubmodule;
      default = {};
      description = "Backward-compatible single Forgejo application token.";
    };

    applicationTokens = mkOption {
      type = types.attrsOf tokenSubmodule;
      default = {};
      description = "Forgejo application tokens registered through fj, keyed by host name.";
    };
  };

  config = lib.mkMerge [
    (mkIf cfg.enable {
      home.packages = [cfg.package completionPackage];
    })

    (mkIf (enabledTokens != {}) {
      assertions = tokenAssertions;
      systemd.user.services = tokenUnits;
      systemd.user.paths = tokenPaths;
    })
  ];
}
