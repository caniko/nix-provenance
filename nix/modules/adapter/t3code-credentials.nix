# Bind per-user OAuth credentials into existing T3 Code runner instances.
# The shared t3code server never receives provider credentials; each
# `t3-runner@<user>` instance keeps only its own user's paths.
{self}: {
  config,
  lib,
  pkgs,
  ...
}: let
  cfg = config.nix-provenance.t3code;
  creds = (self.lib or {}).credentials or (import ../../lib/credentials.nix {inherit lib;});
  services = config.systemd.services or {};
  # An entry with no credential source must not create or modify any unit.
  active = lib.filterAttrs (_: settings: settings.claudeTokenFile != null || settings.openaiConfigFile != null) cfg.users;
  activeUsers = builtins.attrNames active;
  templateOwned = creds.isTemplateOwned {
    inherit services;
    template = "t3-runner@";
  };
  instanceOwned = user:
    creds.isInstanceOwned {
      inherit services user;
      unit = "t3-runner@${user}";
    };
  oauthName = user: "provenance-oauth-${user}-openai";
  # Only order against the normal OAuth reconciliation unit. The -initialize
  # unit stays explicit and must never be pulled in by a boot-time runner.
  settingsEnv = settings:
    lib.optionalAttrs (settings.claudeTokenFile != null) {
      T3CODE_CLAUDE_OAUTH_TOKEN_FILE = creds.credentialDirPath "claude-oauth";
    }
    // lib.optionalAttrs (settings.openaiConfigFile != null) {
      T3CODE_OPENAI_OAUTH_COMMAND = lib.getExe settings.openaiPackage;
      T3CODE_OPENAI_OAUTH_CONFIG_FILE = toString settings.openaiConfigFile;
    };
in {
  options.nix-provenance.t3code.users = lib.mkOption {
    default = {};
    type = lib.types.attrsOf (lib.types.submodule {
      options = {
        claudeTokenFile = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          description = "Literal absolute runtime Claude token file, normally config.age.secrets.<name>.path. Loaded as the claude-oauth systemd credential; its contents never enter Nix.";
        };
        openaiConfigFile = lib.mkOption {
          type = lib.types.nullOr (lib.types.either lib.types.path lib.types.str);
          default = null;
          description = "Public OpenAI OAuth helper manifest path (store path or literal absolute runtime string). Never a secret.";
        };
        openaiPackage = lib.mkOption {
          type = lib.types.package;
          default = self.packages.${pkgs.stdenv.hostPlatform.system}.provenance-oauth;
          defaultText = lib.literalMD "`self.packages.<system>.provenance-oauth`";
          description = "OAuth helper executable handed to the runner through T3CODE_OPENAI_OAUTH_COMMAND.";
        };
      };
    });
    description = "Per-Linux-user T3 Code runner credential bindings. Only an existing systemd.services.\"t3-runner@<user>\" instance is modified.";
  };

  config = lib.mkMerge [
    {
      assertions = [
        {
          assertion = lib.all creds.isSafeUser (builtins.attrNames cfg.users);
          message = "nix-provenance.t3code user keys must be literal Linux usernames.";
        }
        {
          assertion = lib.all (user: builtins.hasAttr user (config.users.users or {})) activeUsers;
          message = "nix-provenance.t3code may only bind existing Linux users.";
        }
        {
          assertion = active == {} || templateOwned;
          message = "nix-provenance.t3code requires the existing t3-runner@ template with User=%i and an ExecStart.";
        }
        {
          assertion = lib.all instanceOwned activeUsers;
          message = "nix-provenance.t3code must bind an existing t3-runner@<user> instance that owns the runner ExecStart.";
        }
        {
          assertion =
            lib.all (settings:
              (settings.claudeTokenFile == null || creds.isLiteralRuntimePath settings.claudeTokenFile)
              && (settings.openaiConfigFile == null || creds.isPublicManifestPath settings.openaiConfigFile))
            (builtins.attrValues active);
          message = "nix-provenance.t3code sources must be literal paths: Claude tokens are runtime files outside the store; OpenAI manifests are public paths without specifiers.";
        }
      ];
    }
    (lib.mkIf (active != {}) {
      systemd.services =
        lib.mapAttrs' (user: settings:
          lib.nameValuePair "t3-runner@${user}" (creds.mkUnitBinding {
            inherit services user;
            credentials = lib.optionalAttrs (settings.claudeTokenFile != null) {
              claude-oauth = settings.claudeTokenFile;
            };
            environment = settingsEnv settings;
            oauthUnit =
              if settings.openaiConfigFile != null
              then oauthName user
              else null;
          }))
        active;
    })
  ];
}
