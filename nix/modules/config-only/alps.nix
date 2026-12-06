{
  config,
  lib,
  options,
  pkgs,
  ...
}: let
  inherit (lib) mkDefault mkEnableOption mkIf mkMerge mkOption types;
  cfg = config.nix-provenance.alps;
  mail = config.mailserver;
  integrated = cfg.mailserverIntegration.enable && options ? mailserver && mail.enable;
  manageSieveAvailable = integrated && mail.listeners.manageSieve.enable && !mail.listeners.manageSieve.ssl;
  certHost = cfg.tls.acmeHost;
  validCert = certHost != null && certHost != "";
  credentialDir = "/run/credentials/alps.service";
  mailUnits = ["postfix.service" "dovecot.service"];
  acmeUnit = "acme-order-renew-${certHost}.service";
  optionalString = description:
    mkOption {
      type = types.nullOr types.str;
      default = null;
      inherit description;
    };
  limit = description:
    mkOption {
      type = types.nullOr types.ints.positive;
      default = null;
      inherit description;
    };
  nonNull = lib.filterAttrs (_: value: value != null);
in {
  options.nix-provenance.alps = {
    enable = mkEnableOption "Alps webmail";
    package = lib.mkPackageOption pkgs "alps" {};
    listenAddress = mkOption {
      type = types.str;
      default = "127.0.0.1:1323";
      description = "Alps listen address and port.";
    };
    trustedProxies = mkOption {
      type = types.listOf types.str;
      default = ["127.0.0.1/32" "::1/128"];
      description = "Proxy networks trusted by Alps.";
    };
    rateLimit.enable = mkEnableOption "Alps request rate limiting" // {default = true;};
    session = {
      minutes = limit "Idle session lifetime in minutes.";
      maxIdleMinutes = limit "Upper limit on the idle session timeout, in minutes.";
      maxSessions = limit "Maximum concurrent sessions globally.";
      maxSessionsPerUser = limit "Maximum concurrent sessions per user.";
    };
    attachment = {
      maxMiB = limit "Maximum attachment size in MiB.";
      maxSessionMiB = limit "Maximum attachment storage per session in MiB.";
      maxGlobalMiB = limit "Maximum global attachment storage in MiB.";
    };
    timeout = {
      readSeconds = limit "HTTP read timeout in seconds.";
      writeSeconds = limit "HTTP write timeout in seconds.";
    };
    webauthn = {
      rpId = optionalString "WebAuthn relying party ID.";
      origins = mkOption {
        type = types.nullOr (types.listOf types.str);
        default = null;
        description = "Allowed WebAuthn origins.";
      };
    };
    extraSettings = mkOption {
      type = types.toml;
      default = {};
      description = "Additional Alps settings. Use the typed options for settings declared by this module.";
    };
    tls = {
      enable = mkEnableOption "HTTPS using a NixOS ACME certificate" // {default = true;};
      acmeHost = optionalString "Name of an existing security.acme.certs entry.";
    };
    plugins = {
      base.enable = mkEnableOption "the Alps base webmail plugin" // {default = true;};
      manageSieve = {
        enable = mkEnableOption "the Alps ManageSieve plugin" // {default = true;};
        server = optionalString "ManageSieve server URI.";
      };
    };
    imap.server = optionalString "IMAP server URI.";
    smtp.server = optionalString "SMTP server URI.";
    mailserverIntegration.enable = mkEnableOption "endpoint and unit wiring for Simple NixOS Mailserver";
  };

  config = mkIf cfg.enable (mkMerge [
    {
      assertions = [
        {
          assertion = !cfg.tls.enable || validCert;
          message = "nix-provenance.alps.tls.acmeHost must name an existing ACME certificate when TLS is enabled.";
        }
        {
          assertion = !cfg.mailserverIntegration.enable || integrated;
          message = "nix-provenance.alps.mailserverIntegration requires an enabled Simple NixOS Mailserver.";
        }
        {
          assertion = !integrated || !cfg.plugins.manageSieve.enable || manageSieveAvailable;
          message = "nix-provenance.alps.plugins.manageSieve requires an enabled mailserver ManageSieve listener without implicit TLS.";
        }
      ];
      services.alps = {
        enable = true;
        inherit (cfg) package;
        settings = mkMerge [
          cfg.extraSettings
          {
            server =
              nonNull {
                session_minutes = cfg.session.minutes;
                max_session_minutes = cfg.session.maxIdleMinutes;
                max_sessions = cfg.session.maxSessions;
                max_sessions_per_user = cfg.session.maxSessionsPerUser;
                max_attachment_mib = cfg.attachment.maxMiB;
                max_session_attachment_mib = cfg.attachment.maxSessionMiB;
                max_global_attachment_mib = cfg.attachment.maxGlobalMiB;
                read_timeout_sec = cfg.timeout.readSeconds;
                write_timeout_sec = cfg.timeout.writeSeconds;
              }
              // {
                addr = cfg.listenAddress;
                trusted_proxies = cfg.trustedProxies;
                rate_limit.enabled = cfg.rateLimit.enable;
              };
            tls.enabled = cfg.tls.enable;
            provider = {
              type = "imap";
              imap = nonNull {inherit (cfg.imap) server;};
            };
            smtp = nonNull {inherit (cfg.smtp) server;};
            plugin = {
              base.enabled = cfg.plugins.base.enable;
              managesieve = nonNull {
                enabled = cfg.plugins.manageSieve.enable;
                inherit (cfg.plugins.manageSieve) server;
              };
            };
            webauthn = nonNull {
              rpid = cfg.webauthn.rpId;
              inherit (cfg.webauthn) origins;
            };
          }
        ];
      };
      systemd.services.alps.serviceConfig = {
        AmbientCapabilities = "";
        CapabilityBoundingSet = "";
        UMask = "0077";
      };
    }
    (mkIf integrated {
      nix-provenance.alps = {
        imap.server = mkDefault "imaps://${mail.fqdn}:${toString mail.listeners.imaps.port}";
        smtp.server = mkDefault "smtps://${mail.fqdn}:${toString mail.listeners.submissions.port}";
        plugins.manageSieve.server = mkIf manageSieveAvailable (mkDefault "managesieve://${mail.fqdn}:${toString mail.listeners.manageSieve.port}");
      };
      services.dovecot2.settings = {
        "protocol imap".imap_metadata = true;
        mail_attribute."dict file".path = "%{home}/dovecot-attributes";
      };
      systemd.services.alps = {
        after = mailUnits;
        requires = mailUnits;
      };
    })
    (mkIf (cfg.tls.enable && validCert) {
      services.alps.settings.tls = {
        provider = "file";
        cert_file = "${credentialDir}/fullchain.pem";
        key_file = "${credentialDir}/key.pem";
      };
      security.acme.certs.${certHost}.reloadServices = ["alps.service"];
      systemd.services.alps = {
        after = [acmeUnit];
        wants = [acmeUnit];
        serviceConfig = {
          ExecReload = [""];
          LoadCredential = map (name: "${name}:${config.security.acme.certs.${certHost}.directory}/${name}") ["fullchain.pem" "key.pem"];
        };
      };
    })
  ]);
}
