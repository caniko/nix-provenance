{self}: {
  config,
  lib,
  pkgs,
  ...
}: let
  inherit (lib) mkEnableOption mkIf mkOption types;
  cfg = config.nix-provenance.deltachat;
  inherit (cfg) login;
  nullableString = description:
    mkOption {
      type = types.nullOr types.str;
      default = null;
      inherit description;
    };
  endpoint = {
    host = nullableString "Override the hostname in the encrypted mailbox document.";
    port = mkOption {
      type = types.nullOr (types.ints.between 1 65535);
      default = null;
      description = "Override the explicit TLS port in the encrypted mailbox document.";
    };
    security = mkOption {
      type = types.nullOr (types.enum ["ssl" "starttls"]);
      default = null;
      description = "Override the explicit TLS socket mode in the encrypted mailbox document.";
    };
  };
  runtimePrefix = "\${XDG_RUNTIME_DIR}/";
  validAbsolutePath = path:
    lib.hasPrefix "/" path && builtins.match ".*[[:cntrl:]].*" path == null;
  validIdentity = path:
    validAbsolutePath path
    && !builtins.hasContext path
    && !lib.hasPrefix builtins.storeDir (toString path)
    && !lib.hasInfix "//" path
    && !lib.hasInfix "/../" "${path}/"
    && !lib.hasInfix "/./" "${path}/";
  validCiphertext =
    login.accountFile
    != null
    && lib.hasSuffix ".age" login.accountFile
    && (validAbsolutePath login.accountFile || (lib.hasPrefix runtimePrefix login.accountFile && validAbsolutePath (lib.removePrefix "\${XDG_RUNTIME_DIR}" login.accountFile)));
  percentEscape = lib.replaceStrings ["%"] ["%%"];
  quote = arg: builtins.toJSON (percentEscape arg);
  credentialPath =
    if !validCiphertext
    then ""
    else if lib.hasPrefix runtimePrefix login.accountFile
    then "%t/${percentEscape (lib.removePrefix runtimePrefix login.accountFile)}"
    else percentEscape login.accountFile;
  endpointArgs = name: connection:
    lib.optionals (connection.host != null) ["--${name}-host" (quote connection.host)]
    ++ lib.optionals (connection.port != null) ["--${name}-port" (toString connection.port)]
    ++ lib.optionals (connection.security != null) ["--${name}-security" connection.security];
  version = package: package.version or "0";
  authUnit = "deltachat-auth.service";
in {
  options.nix-provenance.deltachat = {
    client = {
      enable = mkEnableOption "Delta Chat Desktop";
      package = lib.mkPackageOption pkgs "deltachat-desktop" {};
      autostart = mkEnableOption "starting Delta Chat Desktop with the graphical session";
    };
    login = {
      enable = mkEnableOption "reconciling an existing mailbox into Delta Chat at graphical session startup";
      rpcServerPackage = lib.mkPackageOption pkgs "deltachat-rpc-server" {};
      adapterPackage = mkOption {
        type = types.package;
        default = self.packages.${pkgs.stdenv.hostPlatform.system}.deltachat-auth;
        description = "Delta Chat runtime credential adapter.";
      };
      accountFile = nullableString "Absolute or XDG_RUNTIME_DIR-relative path to the rekeyed .age ciphertext.";
      identityPaths = mkOption {
        type = types.listOf types.str;
        default = [];
        description = "Absolute paths to private SSH-ed25519 or X25519 home identities.";
      };
      credentialUnits = mkOption {
        type = types.listOf types.str;
        default = [];
        description = "User units providing the ciphertext and identity files before login.";
      };
      imap = endpoint;
      smtp = endpoint;
      strictTls = mkOption {
        type = types.bool;
        default = true;
        description = "Require valid certificates for both IMAP and SMTP (otherwise use Core's automatic policy).";
      };
      timeoutSeconds = mkOption {
        type = types.ints.between 1 300;
        default = 60;
        description = "Total Delta Chat login timeout, including all configuration attempts and retry delays.";
      };
      retryAttempts = mkOption {
        type = types.ints.between 1 10;
        default = 3;
        description = "Maximum configuration attempts, including the first, for transient mail connection failures.";
      };
      retryDelaySeconds = mkOption {
        type = types.ints.between 1 60;
        default = 5;
        description = "Delay before retrying a transient mail connection failure, within the login timeout.";
      };
    };
  };

  config = lib.mkMerge [
    (mkIf cfg.client.enable {
      home.packages = [cfg.client.package];
    })
    (mkIf (cfg.client.enable && cfg.client.autostart) {
      systemd.user.services.deltachat-desktop = {
        Unit = {
          Description = "Delta Chat Desktop";
          After = ["graphical-session-pre.target"] ++ lib.optional login.enable authUnit;
          Requires = lib.optional login.enable authUnit;
          PartOf = ["graphical-session.target"];
        };
        Service.ExecStart = ":${quote (lib.getExe cfg.client.package)}";
        Install.WantedBy = ["graphical-session.target"];
      };
    })
    (mkIf login.enable {
      assertions = [
        {
          assertion = pkgs.stdenv.hostPlatform.isLinux;
          message = "nix-provenance.deltachat.login requires Linux.";
        }
        {
          assertion = validCiphertext && login.identityPaths != [] && lib.all validIdentity login.identityPaths;
          message = "Delta Chat login requires a .age accountFile and literal absolute identityPaths outside the Nix store.";
        }
        {
          assertion = lib.versionAtLeast (version login.rpcServerPackage) "2.69.0";
          message = "Delta Chat login requires login.rpcServerPackage version 2.69.0 or newer.";
        }
        {
          assertion = !cfg.client.enable || lib.versions.majorMinor (version cfg.client.package) == lib.versions.majorMinor (version login.rpcServerPackage);
          message = "Delta Chat client.package and login.rpcServerPackage must share the same major.minor version.";
        }
      ];
      systemd.user.services.deltachat-auth = {
        Unit = {
          Description = "Reconcile the declared Delta Chat mailbox";
          After = ["graphical-session-pre.target"] ++ login.credentialUnits;
          Requires = login.credentialUnits;
          PartOf = ["graphical-session.target"];
        };
        Service = {
          Type = "oneshot";
          RemainAfterExit = true;
          LoadCredential = ["account.age:${credentialPath}"];
          ExecStart = lib.concatStringsSep " " ([
              ":${quote (lib.getExe login.adapterPackage)}"
              "login"
              "--encrypted-file"
              "%d/account.age"
              "--rpc-server"
              (quote (lib.getExe login.rpcServerPackage))
              "--strict-tls"
              (lib.boolToString login.strictTls)
              "--timeout-seconds"
              (toString login.timeoutSeconds)
              "--retry-attempts"
              (toString login.retryAttempts)
              "--retry-delay-seconds"
              (toString login.retryDelaySeconds)
            ]
            ++ lib.concatMap (path: ["--identity" (quote path)]) login.identityPaths
            ++ endpointArgs "imap" login.imap
            ++ endpointArgs "smtp" login.smtp);
          LimitCORE = 0;
          CoredumpFilter = "0x0";
          LimitMEMLOCK = "8M";
          MemorySwapMax = 0;
          TimeoutStartSec = login.timeoutSeconds;
          TimeoutStopSec = 5;
          UMask = "0077";
        };
        Install.WantedBy = ["graphical-session.target"];
      };
    })
  ];
}
