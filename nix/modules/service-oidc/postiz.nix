{self}: {
  config,
  lib,
  pkgs,
  ...
}: let
  inherit (lib) mkEnableOption mkIf mkOption optionalAttrs types;
  postiz = config.services.postiz or {};
  cfg = config.services.postiz.provision;
  system = pkgs.stdenv.hostPlatform.system;
  exe = lib.getExe cfg.provisionPackage;
  stateDir = "/var/lib/postiz-provision";
  oauthEnvFile = "/run/postiz-provision/oauth.env";
  notRuntime = f: !(lib.hasPrefix "/" f) || lib.hasPrefix builtins.storeDir f || lib.elem ".." (lib.splitString "/" f);

  stateFile = pkgs.writeText "postiz-provision-state.json" (builtins.toJSON {
    inherit (cfg) url database;
    allow_pending = cfg.allowPending;
    tokens =
      lib.mapAttrs (_: t:
        {
          inherit (t) path owner group mode;
        }
        // optionalAttrs (t.organization != null) {inherit (t) organization;}
        // optionalAttrs (t.ownerEmail != null) {owner_email = t.ownerEmail;})
      cfg.tokens;
    notify_units = cfg.notifyUnits;
  });
in {
  options.services.postiz.provision = {
    enable = mkEnableOption "declarative Postiz OIDC wiring and automatic Organization API key gathering";

    provisionPackage = mkOption {
      type = types.package;
      default = lib.attrByPath ["packages" system "postiz-provision"] pkgs.postiz-provision self;
      defaultText = "self.packages.\${system}.postiz-provision";
      description = "postiz-provision binary.";
    };

    url = mkOption {
      type = types.str;
      default = "http://${postiz.host or "127.0.0.1"}:${toString (postiz.backendPort or 4247)}";
      defaultText = lib.literalExpression ''"http://''${config.services.postiz.host}:''${toString config.services.postiz.backendPort}"'';
      description = "Loopback backend URL used to probe readiness and verify gathered API keys.";
    };

    database = mkOption {
      type = types.str;
      default = postiz.database.name or "postiz";
      defaultText = lib.literalExpression "config.services.postiz.database.name";
      description = "Local PostgreSQL database name for Postiz.";
    };

    allowPending = mkOption {
      type = types.bool;
      default = true;
      description = ''
        Exit cleanly without writing token files when no matching Postiz
        organization exists yet (for example before first UI signup under
        DISABLE_REGISTRATION=true). Set false to fail hard if no org exists.
      '';
    };

    watchInterval = mkOption {
      type = types.nullOr types.str;
      default = "1min";
      description = ''
        Periodic reconciliation interval (`OnUnitInactiveSec`) so API keys are
        picked up automatically after first org creation or UI rotation. Set
        null to disable the timer.
      '';
    };

    notifyUnits = mkOption {
      type = types.listOf types.str;
      default = [];
      example = ["fleetix-hub.service"];
      description = ''
        Systemd service or target units to `try-restart --no-block` whenever a
        declared token file is newly created or rotated.
      '';
    };

    readyTimeoutSeconds = mkOption {
      type = types.ints.positive;
      default = 60;
      description = "Seconds to wait for Postiz backend readiness before failing.";
    };

    oauth = {
      enable = mkEnableOption "Postiz Generic OIDC authentication wiring";
      authUrl = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "OIDC authorization endpoint URL (POSTIZ_OAUTH_AUTH_URL).";
      };
      tokenUrl = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "OIDC token endpoint URL (POSTIZ_OAUTH_TOKEN_URL).";
      };
      userInfoUrl = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "OIDC userinfo endpoint URL (POSTIZ_OAUTH_USERINFO_URL).";
      };
      clientId = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "OIDC client identifier (POSTIZ_OAUTH_CLIENT_ID).";
      };
      clientSecretFile = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = ''
          Runtime file (not a store path) holding the OIDC client secret
          (POSTIZ_OAUTH_CLIENT_SECRET), loaded via LoadCredential into a
          root-owned 0600 tmpfs EnvironmentFile.
        '';
      };
      displayName = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Optional sign-in button label (NEXT_PUBLIC_POSTIZ_OAUTH_DISPLAY_NAME).";
      };
      logoUrl = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Optional sign-in button logo URL (NEXT_PUBLIC_POSTIZ_OAUTH_LOGO_URL).";
      };
    };

    tokens = mkOption {
      default = {};
      description = ''
        Postiz Organization Public API keys gathered from local PostgreSQL,
        verified against Postiz's loopback Public API, and installed atomically
        at `path`.
      '';
      type = types.attrsOf (types.submodule ({name, ...}: {
        options = {
          organization = mkOption {
            type = types.nullOr types.str;
            default = null;
            description = "Optional Organization name filter. Null selects the earliest active organization.";
          };
          ownerEmail = mkOption {
            type = types.nullOr types.str;
            default = null;
            description = "Optional SUPERADMIN/ADMIN member email filter.";
          };
          path = mkOption {
            type = types.str;
            default = "${stateDir}/tokens/${name}";
            description = "Runtime file receiving the gathered Postiz API key.";
          };
          owner = mkOption {
            type = types.str;
            default = "root";
            description = "Owner (name or uid) of the token file.";
          };
          group = mkOption {
            type = types.str;
            default = "root";
            description = "Group (name or gid) of the token file.";
          };
          mode = mkOption {
            type = types.strMatching "0?[0-7]{3}";
            default = "0400";
            description = "Octal mode of the token file (must not grant world access).";
          };
        };
      }));
    };
  };

  config = mkIf cfg.enable {
    assertions = [
      {
        assertion = postiz.enable or false;
        message = "services.postiz.provision requires services.postiz.enable = true.";
      }
      {
        assertion = builtins.match "https://[^@/?#]+/?|http://(127\\.0\\.0\\.1|localhost|[[]::1[]])(:[0-9]+)?/?" cfg.url != null;
        message = "services.postiz.provision.url must be an https:// or loopback http:// origin without path, query or credentials.";
      }
      {
        assertion = builtins.match "[A-Za-z_][A-Za-z0-9_-]{0,62}" cfg.database != null;
        message = "services.postiz.provision.database must be a valid PostgreSQL identifier.";
      }
      {
        assertion = lib.all (n: builtins.match "[A-Za-z0-9._-]+" n != null) (lib.attrNames cfg.tokens);
        message = "services.postiz.provision.tokens names must match [A-Za-z0-9._-]+.";
      }
      {
        assertion = !(lib.any (t: notRuntime (toString t.path)) (lib.attrValues cfg.tokens));
        message = "services.postiz.provision.tokens.*.path must be an absolute runtime path without `..` outside ${builtins.storeDir}.";
      }
      {
        assertion = lib.all (t: builtins.match "0?[0-7]{2}0" t.mode != null) (lib.attrValues cfg.tokens);
        message = "services.postiz.provision.tokens.*.mode must not grant world permissions (last octal digit must be 0).";
      }
      {
        assertion = lib.all (u: builtins.match "[A-Za-z0-9@._-]+\\.(service|target)" u != null) cfg.notifyUnits;
        message = "services.postiz.provision.notifyUnits entries must be valid systemd .service or .target unit names.";
      }
      {
        assertion =
          !cfg.oauth.enable
          || (
            cfg.oauth.authUrl
            != null
            && cfg.oauth.tokenUrl != null
            && cfg.oauth.userInfoUrl != null
            && cfg.oauth.clientId != null
            && cfg.oauth.clientSecretFile != null
          );
        message = "services.postiz.provision.oauth requires authUrl, tokenUrl, userInfoUrl, clientId, and clientSecretFile when enabled.";
      }
      {
        assertion = !cfg.oauth.enable || !(notRuntime (toString cfg.oauth.clientSecretFile));
        message = "services.postiz.provision.oauth.clientSecretFile must be an absolute runtime path without `..` outside ${builtins.storeDir}.";
      }
    ];

    systemd.services.postiz-backend = mkIf cfg.oauth.enable {
      environment = {
        POSTIZ_GENERIC_OAUTH = "true";
        POSTIZ_OAUTH_AUTH_URL = cfg.oauth.authUrl;
        POSTIZ_OAUTH_TOKEN_URL = cfg.oauth.tokenUrl;
        POSTIZ_OAUTH_USERINFO_URL = cfg.oauth.userInfoUrl;
        POSTIZ_OAUTH_CLIENT_ID = cfg.oauth.clientId;
      };
      serviceConfig = {
        LoadCredential = ["oauth-client-secret:${cfg.oauth.clientSecretFile}"];
        RuntimeDirectory = "postiz-provision";
        RuntimeDirectoryMode = "0700";
        ExecStartPre = ["+${exe} oauth-env --client-secret-file %d/oauth-client-secret --out ${oauthEnvFile}"];
        EnvironmentFile = lib.mkAfter ["-${oauthEnvFile}"];
      };
    };

    systemd.services.postiz-frontend = mkIf cfg.oauth.enable {
      environment =
        {
          POSTIZ_GENERIC_OAUTH = "true";
        }
        // optionalAttrs (cfg.oauth.displayName != null) {
          NEXT_PUBLIC_POSTIZ_OAUTH_DISPLAY_NAME = cfg.oauth.displayName;
        }
        // optionalAttrs (cfg.oauth.logoUrl != null) {
          NEXT_PUBLIC_POSTIZ_OAUTH_LOGO_URL = cfg.oauth.logoUrl;
        };
    };

    systemd.services.postiz-provision = {
      description = "Gather and verify declared Postiz Organization API keys";
      after = ["postiz-backend.service" "postiz-migrate.service" "postgresql.target"];
      requires = ["postiz-backend.service" "postgresql.target"];
      partOf = ["postiz-backend.service"];
      wantedBy = ["multi-user.target"];
      restartTriggers = [stateFile];
      unitConfig.StartLimitIntervalSec = 0;
      serviceConfig = {
        Type = "oneshot";
        StateDirectory = "postiz-provision";
        StateDirectoryMode = "0755";
        UMask = "0077";
        ExecStart = "${exe} reconcile --state ${stateFile} --runuser ${pkgs.util-linux}/bin/runuser --psql ${config.services.postgresql.package}/bin/psql --systemctl ${config.systemd.package}/bin/systemctl --ready-timeout ${toString cfg.readyTimeoutSeconds}";
        TimeoutStartSec = "${toString (cfg.readyTimeoutSeconds + 30)}s";
      };
    };

    systemd.timers.postiz-provision = mkIf (cfg.watchInterval != null && cfg.tokens != {}) {
      description = "Periodically gather newly created or rotated Postiz Organization API keys";
      partOf = ["postiz-backend.service"];
      after = ["postiz-backend.service"];
      wantedBy = ["timers.target"];
      timerConfig = {
        OnUnitInactiveSec = cfg.watchInterval;
        AccuracySec = "15s";
        Unit = "postiz-provision.service";
      };
    };
  };
}
