{
  config,
  lib,
  pkgs,
  self,
  ...
}: let
  host = "mail.example.test";
  settings = config.services.alps.settings;
  unit = config.systemd.services.alps;
  cert = config.security.acme.certs.${host};
in {
  imports = [self.nixosModules.alps];
  # The consumer supplies Simple NixOS Mailserver; this fixture describes its
  # public option shape without importing a second mail stack into the flake.
  options.mailserver = {
    enable = lib.mkEnableOption "fixture mailserver";
    fqdn = lib.mkOption {type = lib.types.str;};
    listeners = {
      imaps.port = lib.mkOption {type = lib.types.port;};
      submissions.port = lib.mkOption {type = lib.types.port;};
      manageSieve = {
        enable = lib.mkEnableOption "fixture ManageSieve listener";
        ssl = lib.mkEnableOption "fixture ManageSieve implicit TLS";
        port = lib.mkOption {type = lib.types.port;};
      };
    };
  };
  config = {
    system.stateVersion = "26.05";
    mailserver = {
      enable = true;
      fqdn = host;
      listeners = {
        imaps.port = 993;
        submissions.port = 465;
        manageSieve = {
          enable = lib.mkDefault true;
          ssl = lib.mkDefault false;
          port = 4190;
        };
      };
    };
    security.acme = {
      acceptTerms = true;
      defaults.email = "operator@example.test";
      certs.${host}.listenHTTP = "127.0.0.1:8089";
    };
    nix-provenance.alps = {
      enable = true;
      mailserverIntegration.enable = true;
      tls.acmeHost = host;
      session.maxIdleMinutes = 120;
      extraSettings.server.max_form_mib = 5;
    };
    system.build.alpsEval =
      assert builtins.all (a: a.assertion || !(lib.hasPrefix "nix-provenance.alps" a.message)) config.assertions;
      assert settings.plugin.base.enabled && settings.plugin.managesieve.enabled;
      assert settings.plugin.managesieve.server == "managesieve://${host}:4190";
      assert settings.provider.imap.server == "imaps://${host}:993";
      assert settings.smtp.server == "smtps://${host}:465";
      assert settings.server.max_session_minutes == 120 && settings.server.max_form_mib == 5;
      assert settings.server.rate_limit.enabled;
      assert settings.tls.provider == "file" && settings.tls.enabled;
      assert settings.tls.cert_file == "/run/credentials/alps.service/fullchain.pem";
      assert config.services.dovecot2.settings."protocol imap".imap_metadata;
      assert config.services.dovecot2.settings.mail_attribute."dict file".path == "%{home}/dovecot-attributes";
      assert lib.all (service: builtins.elem service unit.requires && builtins.elem service unit.after) ["postfix.service" "dovecot.service"];
      assert config.systemd.services ? "acme-order-renew-${host}";
      assert builtins.elem "acme-order-renew-${host}.service" unit.wants && builtins.elem "acme-order-renew-${host}.service" unit.after;
      assert builtins.elem "alps.service" cert.reloadServices;
      assert unit.serviceConfig.LoadCredential == ["fullchain.pem:${cert.directory}/fullchain.pem" "key.pem:${cert.directory}/key.pem"];
      assert unit.serviceConfig.ExecReload == [""] && unit.serviceConfig.UMask == "0077";
        pkgs.runCommand "alps-eval" {} "touch $out";
  };
}
