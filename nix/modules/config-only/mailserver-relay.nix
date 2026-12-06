{self}: {
  config,
  lib,
  pkgs,
  ...
}: let
  inherit (lib) mkEnableOption mkIf mkOption types;
  cfg = config.nix-provenance.mailserver-relay;
  postfix = config.services.postfix;
  creds = self.lib.credentials;
  token = description:
    mkOption {
      type = types.strMatching "[^[:space:][:cntrl:]]+";
      inherit description;
    };
  triggerList = description:
    mkOption {
      type = types.listOf (types.either types.pathInStore types.str);
      default = [];
      inherit description;
    };
  core = lib.getExe' pkgs.coreutils;
  render = pkgs.writeShellScript "postfix-relay-map" ''
    set -eu
    umask 077
    map=${lib.escapeShellArg cfg.relayMapPath}
    map="''${1:-$map}"
    # Remove the plaintext artifact left by older versions before regeneration.
    ${core "rm"} -f -- "$map"
    staging="$(${core "mktemp"} -d -- "''${map}.XXXXXXXX")"
    trap '${core "rm"} -rf -- "$staging"' EXIT
    if ! LC_ALL=C ${lib.getExe pkgs.gawk} -v RS='\n' -f ${./postfix-relay-map.awk} -- \
      ${lib.escapeShellArg cfg.relayHost} ${lib.escapeShellArg cfg.username} < "$CREDENTIALS_DIRECTORY/relay-password" > "$staging/map"; then
      echo 'Postfix relay password must be one nonempty line with no CR, NUL or trailing whitespace other than one optional terminating LF' >&2
      exit 1
    fi
    if ! ${lib.getExe' postfix.package "postmap"} "hash:$staging/map" >/dev/null 2>&1; then
      echo 'Postfix could not compile the relay SASL map' >&2
      exit 1
    fi
    ${core "chmod"} 0600 "$staging/map.db"
    ${core "chown"} ${lib.escapeShellArg "${postfix.user}:${postfix.group}"} "$staging/map.db"
    ${core "mv"} -fT -- "$staging/map.db" "$map.db"
  '';
in {
  options.nix-provenance.mailserver-relay = {
    enable = mkEnableOption "authenticated outbound Postfix relay";
    relayHost = mkOption {
      type = types.strMatching "[^,[:space:][:cntrl:]]+";
      description = "Single Postfix relay destination, including any brackets and port.";
    };
    username = token "SMTP relay username.";
    passwordFile = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Absolute runtime path to a nonempty single-line relay password, optionally terminated by one LF. CR, NUL and whitespace at the end of the password are not allowed.";
    };
    tlsPolicy = mkOption {
      type = types.enum ["secure" "dane-only"];
      default = "secure";
      description = "Mandatory authenticated Postfix TLS policy for the relay.";
    };
    relayMapPath = mkOption {
      type = types.strMatching "/run/[^[:space:][:cntrl:]]+";
      default = "/run/postfix/relay-sasl";
      description = "Runtime Postfix SASL map path; its parent directory must exist at startup.";
    };
    restartTriggers = triggerList "Rotation markers that restart Postfix.";
    dovecotRestartTriggers = triggerList "Mailbox rotation markers that restart Dovecot to regenerate its password hashes.";
  };

  config = mkIf cfg.enable {
    assertions = [
      {
        assertion = postfix.enable;
        message = "nix-provenance.mailserver-relay requires services.postfix.enable.";
      }
      {
        assertion = cfg.passwordFile != null && creds.isLiteralRuntimePath cfg.passwordFile;
        message = "nix-provenance.mailserver-relay.passwordFile must be a literal absolute runtime path outside the Nix store.";
      }
      {
        assertion = !(lib.hasInfix ":" cfg.username);
        message = "nix-provenance.mailserver-relay.username cannot contain the SASL username/password delimiter (:).";
      }
      {
        assertion = creds.isLiteralRuntimePath cfg.relayMapPath;
        message = "nix-provenance.mailserver-relay.relayMapPath must be a literal runtime path under /run.";
      }
    ];
    services.postfix.settings.main = {
      relayhost = [cfg.relayHost];
      smtp_sasl_auth_enable = true;
      smtp_sasl_password_maps = ["hash:${cfg.relayMapPath}"];
      smtp_sasl_tls_security_options = ["noanonymous"];
      smtp_tls_policy_maps = lib.mkBefore [
        "texthash:${pkgs.writeText "postfix-relay-tls-policy" "${cfg.relayHost} ${cfg.tlsPolicy}\n"}"
      ];
    };
    systemd.services = {
      dovecot = mkIf (cfg.dovecotRestartTriggers != []) {restartTriggers = cfg.dovecotRestartTriggers;};
      postfix = {
        inherit (cfg) restartTriggers;
        serviceConfig = {
          LoadCredential = lib.optional (cfg.passwordFile != null && creds.isLiteralRuntimePath cfg.passwordFile) (creds.mkLoadCredential "relay-password" cfg.passwordFile);
          RuntimeDirectory = "postfix";
          ExecStartPre = [render];
        };
      };
    };
  };
}
