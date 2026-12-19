{self}: {
  config,
  lib,
  pkgs,
  ...
}: let
  inherit (lib) mkEnableOption mkIf mkOption types;
  cfg = config.services.stalwart016;
  json = pkgs.formats.json {};
  system = pkgs.stdenv.hostPlatform.system;

  defaultPackage = pkgs.stalwart_0_16;
  defaultCliPackage = pkgs.stalwart-cli;
  defaultProvisionPackage = lib.attrByPath ["packages" system "stalwart016-provision"] pkgs.stalwart016-provision self;

  credentialPath = self.lib.stalwart.credentialPath;
  creds = self.lib.credentials;
  swlib = self.lib.stalwart;
  isNonEmptyText = swlib.isNonEmptyText;
  normalizeRegistryObject = obj:
    if !lib.isString obj
    then ""
    else let
      trimmed = swlib.trimRustWhitespace obj;
      tail = lib.last (lib.splitString ":" trimmed);
    in
      lib.replaceStrings ["_" "-"] ["" ""] (lib.toLower (swlib.trimRustWhitespace tail));
  isOidcProviderOp = op:
    builtins.isAttrs op && normalizeRegistryObject (op.object or null) == "oidcprovider";
  isSafeProviderFieldValue = key: val:
    if key == "encryptionKey" || key == "signatureKey"
    then swlib.isValidProviderSecretKey val
    else if key == "anonymousClientRegistration" || key == "requireClientRegistration"
    then builtins.isBool val
    else if
      builtins.elem key [
        "authCodeMaxAttempts"
        "authCodeExpiry"
        "refreshTokenExpiry"
        "refreshTokenRenewal"
        "accessTokenExpiry"
        "userCodeExpiry"
        "idTokenExpiry"
      ]
    then builtins.isInt val
    else if key == "signatureAlgorithm"
    then swlib.isNonEmptyText val
    else false;
  isSafeProviderPayload = payload:
    builtins.isAttrs payload
    && lib.all (key: isSafeProviderFieldValue key payload.${key}) (builtins.attrNames payload);
  isSafeRegistryProviderOp = op:
    if !(builtins.isAttrs op && !(op ? outPath) && !(op ? __toString))
    then false
    else if (op ? object) && !(lib.isString op.object)
    then false
    else if !isOidcProviderOp op
    then true
    else
      !(builtins.hasContext op.object)
      && (
        builtins.attrNames op
        == ["@type" "object" "value"]
        || (
          builtins.attrNames op
          == ["@type" "id" "object" "value"]
          && op.id == "singleton"
          && !(builtins.hasContext op.id)
        )
      )
      && op."@type" == "update"
      && !(builtins.hasContext op."@type")
      && isSafeProviderPayload op.value;
  postgres = cfg.datastore.postgresql;
  oidcDir = cfg.oidc.directory;
  oidcProv = cfg.oidc.provider;

  octet = "(0|[1-9][0-9]?|1[0-9][0-9]|2[0-4][0-9]|25[0-5])";
  proxyNetworkType = types.addCheck (types.strMatching "[0-9a-fA-F.:/]+") (value: let
    parts = lib.splitString "/" value;
    address = builtins.head parts;
    v6 = lib.hasInfix ":" address;
    validAddress =
      if v6
      then (builtins.tryEval (builtins.deepSeq (lib.network.ipv6.fromString address) true)).success
      else builtins.match "${octet}\\.${octet}\\.${octet}\\.${octet}" address != null;
    prefix = builtins.elemAt parts 1;
  in
    builtins.length parts
    <= 2
    && validAddress
    && (builtins.length parts
      == 1
      || (
        builtins.match "(0|[1-9][0-9]*)" prefix
        != null
        && lib.toInt prefix
        <= (
          if v6
          then 128
          else 32
        )
      )));

  bootstrapConfig = json.generate "stalwart016-bootstrap.json" {
    "@type" = "PostgreSql";
    inherit (postgres) host;
    inherit (postgres) port;
    inherit (postgres) database;
    authUsername = postgres.username;
    authSecret =
      if postgres.passwordFile == null
      then {"@type" = "None";}
      else {
        "@type" = "File";
        filePath = credentialPath postgres.passwordCredential;
      };
    inherit (postgres) useTls;
    inherit (postgres) allowInvalidCerts;
    inherit (postgres) poolMaxConnections;
  };

  # JSON config for the Rust provisioner binary (generated at eval time,
  # stored in /nix/store).  Runtime credential paths are passed as separate
  # CLI args so systemd's %d specifier can resolve them.
  provisionConfig = json.generate "stalwart016-provision-config.json" {
    migration_marker_file = cfg.provision.migrationMarkerFile;
    registry_marker_file = cfg.provision.registryMarkerFile;
    legacy_marker_file = cfg.provision.markerFile;
    assume_migration_applied = cfg.provision.assumeMigrationApplied;
    generated_plan_file = toString generatedPlanFile;
    migration_apply_files = map toString migrationApplyFiles;
    stalwart_binary = lib.getExe cfg.package;
    stalwart_config = "/etc/stalwart016/config.json";
    inherit (cfg) hostname;
    stalwart_cli_binary = lib.getExe cfg.cliPackage;
    recovery_url = cfg.provision.recoveryUrl;
    recovery_admin_username = cfg.recoveryAdmin.username;
    startup_attempts = cfg.provision.startupAttempts;
    startup_interval_secs = cfg.provision.startupInterval;
    query_output_dir = "/var/lib/stalwart016";
    query_objects = cfg.provision.queryObjects;
    continue_on_error = cfg.provision.continueOnError;
    require_verified_backup_sentinel = cfg.provision.requireVerifiedBackupSentinel;
    store_health_check = cfg.provision.storeHealthCheck.enable;
    probe_table = cfg.provision.storeHealthCheck.probeTable;
    psql_binary =
      if cfg.provision.storeHealthCheck.enable
      then (lib.getExe' pkgs.postgresql "psql")
      else null;
    pg_host = postgres.host;
    pg_port = postgres.port;
    pg_user = postgres.username;
    pg_database = postgres.database;
  };

  enabledListeners =
    lib.filterAttrs (_: listener: listener.enable) cfg.listeners;

  listenerCreateValue =
    lib.mapAttrs (_: listener:
      {
        inherit (listener) name protocol useTls tlsImplicit;
        bind = lib.genAttrs listener.bind (_: true);
      }
      // lib.optionalAttrs (listener.proxyTrustedNetworks != null) {
        overrideProxyTrustedNetworks = lib.genAttrs listener.proxyTrustedNetworks (_: true);
      })
    enabledListeners;

  listenerOps = lib.optional (listenerCreateValue != {}) {
    "@type" = "upsert";
    object = "NetworkListener";
    matchOn = ["name"];
    value = listenerCreateValue;
  };

  oidcDirectoryOps = lib.optionals oidcDir.enable ([
      {
        "@type" = "upsert";
        object = "Directory";
        matchOn = ["description"];
        value.${oidcDir.id} = swlib.oidcDirectory {
          inherit
            (oidcDir)
            description
            issuerUrl
            requireAudience
            requireScopes
            claimUsername
            claimName
            claimGroups
            ;
        };
      }
    ]
    ++ lib.optional oidcDir.setAuthenticationDirectory {
      "@type" = "update";
      object = "Authentication";
      value.directoryId = "#${oidcDir.id}";
    });

  oidcProviderOps = lib.optional oidcProv.enable {
    "@type" = "update";
    object = "OidcProvider";
    value = swlib.oidcProvider {
      inherit (oidcProv) anonymousClientRegistration requireClientRegistration;
      encryptionKey = swlib.mkCredentialSecret oidcProv.encryptionKeyCredential;
    };
  };

  oauthClientOps = lib.optional (cfg.oidc.clients != {}) {
    "@type" = "upsert";
    object = "OAuthClient";
    matchOn = ["clientId"];
    value =
      lib.mapAttrs (_: client: {
        inherit (client) clientId;
        inherit (client) description;
        redirectUris = lib.genAttrs client.redirectUris (_: true);
        contacts = lib.genAttrs client.contacts (_: true);
      })
      cfg.oidc.clients;
  };

  generatedPlan = listenerOps ++ cfg.provision.registryConfig ++ oidcDirectoryOps ++ oidcProviderOps ++ oauthClientOps;
  generatedPlanFile =
    if !(lib.all isSafeRegistryProviderOp cfg.provision.registryConfig)
    then throw "services.stalwart016.oidc: provision.registryConfig OidcProvider updates must use exact non-inline encryptionKey/signatureKey references (File or EnvironmentVariable) and must not partially patch secret keys."
    else
      pkgs.writeText "stalwart016-apply.ndjson"
      (lib.concatMapStrings (op: builtins.toJSON op + "\n") generatedPlan);
  migrationApplyFiles = cfg.provision.migrationApplyFiles ++ cfg.provision.applyFiles;

  # Runtime (non-store) apply inputs — e.g. a live migrate_v016.py export — must be
  # readable from inside the service sandbox. The unit runs with PrivateTmp +
  # ProtectHome + ProtectSystem=strict, which hide the host /tmp, /var/tmp and /home,
  # so their parent directories are bind-mounted read-only into the namespace. The `-`
  # prefix makes a missing source non-fatal (the provision script's pathful guard then
  # reports exactly which input is missing). Store-path inputs are already visible.
  applyInputDirs = lib.pipe migrationApplyFiles [
    (map toString)
    (lib.filter (p: lib.hasPrefix "/" p && !(lib.hasPrefix builtins.storeDir p)))
    (map builtins.dirOf)
    lib.unique
  ];

  asList = value:
    if value == null
    then []
    else if builtins.isList value
    then value
    else [value];

  # Strict allowlist: every credential directive on stalwart.service must use a
  # literal `creds.isSafeName` ID (rejecting empty resets, whitespace padding,
  # `%` specifiers, quotes, globs, and control characters outright).
  # `lib.splitString` propagates string context from the right-hand path of
  # unrelated `types.path` fixtures (e.g. `recovery_admin_password`) onto the
  # left-hand ID slice, so discard context only when inspecting already-joined
  # `id:path` directives; the OIDC credential ID, file path, and matched entry
  # are still checked for zero string context directly.
  credentialIdOf = entry: builtins.unsafeDiscardStringContext (builtins.head (lib.splitString ":" entry));
  isLiteralKeyValueCredential = entry:
    lib.isString entry
    && entry == lib.strings.trim entry
    && !(lib.hasSuffix "\\" entry)
    && builtins.match ".*[[:cntrl:]].*" entry == null
    && lib.hasInfix ":" entry
    && creds.isSafeName (credentialIdOf entry);
  isLiteralImportCredential = entry:
    lib.isString entry
    && entry == lib.strings.trim entry
    && !(lib.hasSuffix "\\" entry)
    && builtins.match ".*[[:cntrl:]].*" entry == null
    && creds.isSafeName entry;

  stalwartServiceCfg = config.systemd.services.stalwart.serviceConfig;
  effectiveLoadCredentials = asList (stalwartServiceCfg.LoadCredential or []);
  effectiveLoadEncrypted = asList (stalwartServiceCfg.LoadCredentialEncrypted or []);
  effectiveSetCredentials =
    asList (stalwartServiceCfg.SetCredential or [])
    ++ asList (stalwartServiceCfg.SetCredentialEncrypted or []);
  effectiveImportCredentials = asList (stalwartServiceCfg.ImportCredential or []);
  allKeyValueCredentialsLiteral = lib.all isLiteralKeyValueCredential (
    effectiveLoadCredentials ++ effectiveLoadEncrypted ++ effectiveSetCredentials
  );
  allImportCredentialsLiteral = lib.all isLiteralImportCredential effectiveImportCredentials;
  collidingCredentialEntries = builtins.filter (entry: isLiteralKeyValueCredential entry && credentialIdOf entry == oidcProv.encryptionKeyCredential) (
    effectiveLoadEncrypted ++ effectiveSetCredentials
  );
  oidcEncryptionKeyEntries =
    builtins.filter (entry: isLiteralKeyValueCredential entry && credentialIdOf entry == oidcProv.encryptionKeyCredential) effectiveLoadCredentials;
  expectedOidcEncryptionKeyEntry =
    if oidcProv.encryptionKeyFile == null
    then null
    else "${oidcProv.encryptionKeyCredential}:${oidcProv.encryptionKeyFile}";

  oidcEncryptionKeyCheck = pkgs.writeScript "stalwart016-check-oidc-encryption-key" ''
    #!${pkgs.python3Minimal}/bin/python3
    import os
    import sys

    cred_dir = os.environ.get("CREDENTIALS_DIRECTORY", "")
    cred_name = ${builtins.toJSON oidcProv.encryptionKeyCredential}
    if not cred_dir:
        sys.stderr.write("stalwart016: CREDENTIALS_DIRECTORY is not set\n")
        sys.exit(1)
    path = os.path.join(cred_dir, cred_name)
    # Exact Unicode White_Space set matching Rust str::trim_end() used by
    # Stalwart's SecretKeyFile::secret().
    rust_ws = (
        "\t\n\x0b\x0c\r \x85\xa0\u1680"
        "\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a"
        "\u2028\u2029\u202f\u205f\u3000"
    )
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
    except OSError as exc:
        sys.stderr.write(f"stalwart016: failed to read OIDC encryption key credential '{cred_name}': {exc}\n")
        sys.exit(1)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        sys.stderr.write(f"stalwart016: OIDC encryption key credential '{cred_name}' is not valid UTF-8\n")
        sys.exit(1)
    if text.rstrip(rust_ws) == "":
        sys.stderr.write(f"stalwart016: OIDC encryption key credential '{cred_name}' is empty or whitespace-only\n")
        sys.exit(1)
  '';

  loadCredentials =
    lib.optional (postgres.passwordFile != null) "${postgres.passwordCredential}:${postgres.passwordFile}"
    ++ lib.optional cfg.provision.enable "${cfg.recoveryAdmin.passwordCredential}:${cfg.recoveryAdmin.passwordFile}"
    ++ lib.optional (oidcProv.encryptionKeyFile != null) "${oidcProv.encryptionKeyCredential}:${oidcProv.encryptionKeyFile}"
    ++ lib.mapAttrsToList (name: path: "${name}:${path}") cfg.credentials;
in {
  options.services.stalwart016 = {
    enable = mkEnableOption "Stalwart 0.16 JSON-bootstrap service";

    package = mkOption {
      type = types.package;
      default = defaultPackage;
      defaultText = "pkgs.stalwart_0_16";
      description = "Stalwart 0.16 package used by the service.";
    };

    cliPackage = mkOption {
      type = types.package;
      default = defaultCliPackage;
      defaultText = "pkgs.stalwart-cli";
      description = "stalwart-cli package used for headless registry provisioning.";
    };

    provisionPackage = mkOption {
      type = types.package;
      default = defaultProvisionPackage;
      defaultText = "self.packages.\${system}.stalwart016-provision";
      description = "stalwart016-provision binary for recovery-mode provisioning.";
    };

    hostname = mkOption {
      type = types.str;
      default = config.networking.fqdnOrHostName;
      description = "Hostname exported as STALWART_HOSTNAME during recovery and normal startup.";
    };

    publicUrl = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Public HTTPS URL used by OAuth clients and discovery consumers.";
    };

    oidc = {
      clients = mkOption {
        type = types.attrsOf (types.submodule ({name, ...}: {
          options = {
            clientId = mkOption {
              type = types.str;
              default = name;
              description = "Stable OAuth client_id presented to the authorization server.";
            };
            description = mkOption {
              type = types.str;
              default = name;
              description = "Administrative description shown for the OAuth client.";
            };
            redirectUris = mkOption {
              type = types.listOf types.str;
              default = [];
              description = "Exact redirect URIs accepted for this public client.";
            };
            contacts = mkOption {
              type = types.listOf types.str;
              default = [];
              description = "Administrative contact email addresses for the client.";
            };
          };
        }));
        default = {};
        description = "Declarative Stalwart OAuth clients, reconciled by the recovery apply plan.";
      };

      directory = {
        enable = mkEnableOption "Stalwart 0.16 OIDC authentication directory";

        id = mkOption {
          type = types.str;
          default = "oidc";
          example = "kanidm-oidc";
          description = "Registry Directory key, also referenced as `#<id>` when setAuthenticationDirectory is enabled.";
        };

        description = mkOption {
          type = types.str;
          default = "OIDC directory";
          example = "Kanidm Stalwart WebUI";
          description = "Registry Directory description used as the upsert matchOn key.";
        };

        issuerUrl = mkOption {
          type = types.nullOr types.str;
          default = null;
          example = "https://auth.example.com/oauth2/openid/stalwart-webui";
          description = "Upstream OIDC issuer URL.";
        };

        requireAudience = mkOption {
          type = types.nullOr types.str;
          default = null;
          example = "stalwart-webui";
          description = "Expected OIDC audience claim; required when oidc.directory.enable is true so Stalwart does not silently retain its built-in default audience.";
        };

        requireScopes = mkOption {
          type = types.listOf types.str;
          default = ["openid" "email"];
          description = "OIDC scopes required by Stalwart (serialized as a 0.16 SET object).";
        };

        claimUsername = mkOption {
          type = types.str;
          default = "email";
          description = "OIDC claim mapped to the Stalwart username.";
        };

        claimName = mkOption {
          type = types.nullOr types.str;
          default = "name";
          description = "OIDC claim mapped to the display name.";
        };

        claimGroups = mkOption {
          type = types.nullOr types.str;
          default = null;
          description = "OIDC claim mapped to groups; null leaves group claims ignored.";
        };

        setAuthenticationDirectory = mkOption {
          type = types.bool;
          default = true;
          description = "Update Authentication.directoryId to `#<id>` after upserting the OIDC directory.";
        };
      };

      provider = {
        enable = mkEnableOption "Stalwart 0.16 OidcProvider registry settings";

        anonymousClientRegistration = mkOption {
          type = types.bool;
          default = false;
          description = "Whether unauthenticated dynamic OAuth client registration is permitted.";
        };

        requireClientRegistration = mkOption {
          type = types.bool;
          default = true;
          description = "Whether OAuth clients must be explicitly registered.";
        };

        encryptionKeyFile = mkOption {
          type = types.nullOr types.str;
          default = null;
          description = ''
            Literal absolute runtime path to the internal OAuth encryption key
            (never a Nix store path), loaded via systemd LoadCredential and
            validated before recovery and normal startup whenever non-null.
            Required when oidc.provider.enable is true; stays bound even if
            oidc.provider.enable is later set to false so Stalwart's persisted
            OidcProvider.encryptionKey registry reference does not dangle. To
            remove the binding, first replace or clear the persisted
            OidcProvider.encryptionKey in Stalwart's registry (via
            services.stalwart016.provision.registryConfig or stalwart-cli) so
            it no longer references /run/credentials/stalwart.service/<credential>,
            then set encryptionKeyFile = null.
          '';
        };

        encryptionKeyCredential = mkOption {
          type = types.str;
          default = "internal_oauth_key";
          description = "LoadCredential name used for OidcProvider.encryptionKey.";
        };
      };
    };

    credentials = mkOption {
      type = types.attrsOf types.path;
      default = {};
      example = {
        cloudflare_token = "/run/secrets/stalwart-cloudflare-token";
      };
      description = ''
        Extra systemd LoadCredential entries for registry objects. Registry
        documents should refer to them with native File secrets such as
        {"@type":"File","filePath":"/run/credentials/stalwart.service/cloudflare_token"}.
      '';
    };

    recoveryAdmin = {
      username = mkOption {
        type = types.str;
        default = "admin";
        description = "Recovery-mode Basic Auth username used by the provisioning hook.";
      };

      passwordFile = mkOption {
        type = types.path;
        description = "File containing the recovery admin password.";
      };

      passwordCredential = mkOption {
        type = types.str;
        default = "recovery_admin_password";
        description = "LoadCredential name for the recovery admin password.";
      };
    };

    datastore.postgresql = {
      host = mkOption {
        type = types.str;
        default = "127.0.0.1";
        description = "PostgreSQL host for the Stalwart DataStore bootstrap JSON.";
      };

      port = mkOption {
        type = types.port;
        default = 5432;
        description = "PostgreSQL port for the Stalwart DataStore bootstrap JSON.";
      };

      database = mkOption {
        type = types.str;
        default = "stalwart";
        description = "PostgreSQL database name.";
      };

      username = mkOption {
        type = types.str;
        default = "stalwart";
        description = "PostgreSQL role name.";
      };

      passwordFile = mkOption {
        type = types.nullOr types.path;
        default = null;
        description = ''
          File containing the PostgreSQL role password. When set, the service
          loads it through systemd LoadCredential and the bootstrap JSON uses a
          native File secret pointing at /run/credentials/stalwart.service.
        '';
      };

      passwordCredential = mkOption {
        type = types.str;
        default = "pg_password";
        description = "LoadCredential name for the PostgreSQL password.";
      };

      useTls = mkOption {
        type = types.bool;
        default = false;
        description = "Whether Stalwart should use TLS for the PostgreSQL connection.";
      };

      allowInvalidCerts = mkOption {
        type = types.bool;
        default = false;
        description = "Whether Stalwart should accept invalid PostgreSQL TLS certificates.";
      };

      poolMaxConnections = mkOption {
        type = types.ints.positive;
        default = 10;
        description = "Maximum PostgreSQL connection pool size.";
      };

      createLocally = mkOption {
        type = types.bool;
        default = true;
        description = ''
          Configure the local NixOS PostgreSQL service, ensure the database and
          owner role, and set the role password in postgresql-setup with an
          empty-file guard.
        '';
      };
    };

    listeners = mkOption {
      type = types.attrsOf (types.submodule ({name, ...}: {
        options = {
          enable = mkOption {
            type = types.bool;
            default = true;
            description = "Whether to provision this NetworkListener object.";
          };

          name = mkOption {
            type = types.str;
            default = name;
            description = "Stalwart NetworkListener name.";
          };

          bind = mkOption {
            type = types.listOf types.str;
            description = "Listener bind addresses in Stalwart 0.16 registry map form.";
          };

          protocol = mkOption {
            type = types.enum ["smtp" "imap" "http"];
            description = "Stalwart listener protocol.";
          };

          useTls = mkOption {
            type = types.bool;
            default = false;
            description = "Whether TLS is enabled for the listener.";
          };

          tlsImplicit = mkOption {
            type = types.bool;
            default = false;
            description = "Whether TLS is implicit rather than STARTTLS / cleartext.";
          };

          proxyTrustedNetworks = mkOption {
            type = types.nullOr (types.listOf proxyNetworkType);
            default = null;
            example = ["10.77.0.1/32"];
            description = ''
              Sources trusted to send PROXY protocol on this listener. Null
              leaves overrideProxyTrustedNetworks unmanaged. A nonempty list
              replaces the listener override. An empty list clears the override
              and inherits SystemSettings.proxyTrustedNetworks; it does not
              disable system-level trust. Restrict origin access separately and
              keep system-level trust empty when listener-scoped trust is used.
              A connection from a trusted source must supply the PROXY header
              before SMTP/IMAP and before TLS, including health probes.
            '';
          };
        };
      }));
      default = {
        smtp = {
          bind = ["[::]:25"];
          protocol = "smtp";
          useTls = false;
          tlsImplicit = false;
        };
        submission = {
          bind = ["[::]:587"];
          protocol = "smtp";
          useTls = true;
          tlsImplicit = false;
        };
        imaps = {
          bind = ["[::]:993"];
          protocol = "imap";
          useTls = true;
          tlsImplicit = true;
        };
      };
      description = ''
        NetworkListener registry objects. The module renders these through
        stalwart-cli apply, not through TOML or the bootstrap JSON.
      '';
    };

    provision = {
      enable = mkOption {
        type = types.bool;
        default = true;
        description = "Run recovery-mode stalwart-cli apply before normal service startup.";
      };

      requireVerifiedBackupSentinel = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "/var/backups/stalwart-016-migration/BACKUP_VERIFIED";
        description = ''
          If set, the recovery-mode provisioning hook REFUSES to run unless a
          non-empty sentinel file exists at this path. Recovery mode is the
          irreversible first 0.16 touch of the datastore (after it, the 0.15.x
          binary can no longer read the DB), so this enforces the "a verified 0.15
          backup must exist first" floor as a hard precondition rather than a
          procedural runbook step. The migration's backup.sh writes this sentinel
          only after a passing verify-restore. Leave null for non-migration hosts.
        '';
      };

      assumeMigrationApplied = mkOption {
        type = types.bool;
        default = false;
        description = ''
          When true, skip re-applying migrationApplyFiles and write the migration
          marker immediately. Use this on the first deploy of the stalwart016
          provisioner to a host whose database already contains the migrated data
          (e.g. a host that went through the 0.15→0.16 cutover before the
          provisioner existed). After one successful start, the marker is written
          and subsequent starts skip migration normally — set this option back to
          false (or remove it) on the next deploy.
        '';
      };

      registryConfig = mkOption {
        type = types.listOf types.attrs;
        default = [];
        description = ''
          Additional raw stalwart-cli apply operations. These are rendered as
          newline-delimited JSON, one operation per line, for stalwart-cli apply.
        '';
      };

      applyFiles = mkOption {
        type = types.listOf (types.either types.path types.str);
        default = [];
        description = ''
          Deprecated compatibility alias for migrationApplyFiles.

          These files are treated as one-time, non-idempotent migration inputs
          and are skipped after migrationMarkerFile exists. Prefer
          migrationApplyFiles in new configurations.
        '';
      };

      migrationApplyFiles = mkOption {
        type = types.listOf (types.either types.path types.str);
        default = [];
        description = ''
          One-time pre-rendered stalwart-cli apply documents, such as a
          migrate_v016.py export. These are applied before the generated
          listener/registry plan, then skipped on later starts once
          migrationMarkerFile exists. String values may name runtime paths that
          are created before service activation, for example a live migration
          export on the target host.
        '';
      };

      queryObjects = mkOption {
        type = types.listOf types.str;
        default = ["NetworkListener" "OAuthClient"];
        description = ''
          Object types queried during recovery-mode provisioning. Results are
          captured under /var/lib/stalwart016/query-<Object>.json for tests and
          operational evidence.
        '';
      };

      recoveryUrl = mkOption {
        type = types.str;
        default = "http://127.0.0.1:8080";
        description = "Recovery listener URL used by stalwart-cli.";
      };

      recoveryProbeObject = mkOption {
        type = types.str;
        default = "NetworkListener";
        description = ''
          Registry object queried with authenticated stalwart-cli while waiting
          for recovery mode. This prevents treating an unrelated listener on the
          recovery port as a ready Stalwart recovery endpoint.
        '';
      };

      continueOnError = mkOption {
        type = types.bool;
        default = false;
        description = "Pass --continue-on-error to stalwart-cli apply.";
      };

      storeHealthCheck = {
        enable = mkOption {
          type = types.bool;
          default = false;
          description = ''
            Before skipping recovery (both markers current), probe the PostgreSQL
            store for a core table.  If the table is missing — for example after
            a PostgreSQL data-directory reinitialisation that wiped the schema —
            force a recovery-mode re-apply that recreates all tables.
            Implies BindsTo=postgresql.service so Stalwart restarts when PG
            restarts.
          '';
        };
        probeTable = mkOption {
          type = types.str;
          default = "f";
          description = "Core table name to probe in the store health check.";
        };
      };

      startupAttempts = mkOption {
        type = types.ints.positive;
        default = 120;
        description = "Number of readiness attempts for the recovery listener.";
      };

      startupInterval = mkOption {
        type = types.str;
        default = "0.25";
        description = "Sleep interval between recovery readiness attempts.";
      };

      markerFile = mkOption {
        type = types.str;
        default = "/var/lib/stalwart016/provisioned";
        description = ''
          Legacy runtime marker used by earlier module revisions. If present, it
          is treated as proof that migration inputs already ran, but registry
          provisioning still uses registryMarkerFile and the generated plan path
          to decide whether the registry plan is current.
        '';
      };

      migrationMarkerFile = mkOption {
        type = types.str;
        default = "/var/lib/stalwart016/migration-applied";
        description = ''
          Runtime marker written after migrationApplyFiles and compatibility
          applyFiles succeed. When present, migration inputs are never re-applied.
        '';
      };

      registryMarkerFile = mkOption {
        type = types.str;
        default = "/var/lib/stalwart016/registry-applied";
        description = ''
          Runtime marker written after the generated listener/registry plan
          succeeds. The marker records the generated plan store path, so changed
          registry content re-enters recovery mode without re-applying migration
          inputs.
        '';
      };
    };
  };

  config = mkIf cfg.enable {
    assertions = [
      {
        assertion = !cfg.provision.enable || cfg.recoveryAdmin.passwordFile != null;
        message = "services.stalwart016.provision.enable requires services.stalwart016.recoveryAdmin.passwordFile.";
      }
      {
        assertion = postgres.passwordFile != null || !postgres.createLocally;
        message = "services.stalwart016.datastore.postgresql.createLocally requires passwordFile so the local role can use scram-sha-256 TCP auth.";
      }
      {
        assertion = !(oidcDir.enable || oidcProv.enable) || cfg.provision.enable;
        message = "services.stalwart016.oidc.directory and oidc.provider require services.stalwart016.provision.enable = true.";
      }
      {
        assertion = !oidcDir.enable || (oidcDir.issuerUrl != null && isNonEmptyText oidcDir.issuerUrl);
        message = "services.stalwart016.oidc.directory.enable requires a non-empty issuerUrl.";
      }
      {
        assertion = !oidcDir.enable || (oidcDir.requireAudience != null && isNonEmptyText oidcDir.requireAudience);
        message = "services.stalwart016.oidc.directory.enable requires a non-empty requireAudience.";
      }
      {
        assertion = !oidcDir.enable || (creds.isSafeName oidcDir.id && isNonEmptyText oidcDir.description);
        message = "services.stalwart016.oidc.directory requires a safe id and non-empty description.";
      }
      {
        assertion =
          !oidcDir.enable
          || (isNonEmptyText oidcDir.claimUsername
            && (oidcDir.claimName == null || isNonEmptyText oidcDir.claimName)
            && (oidcDir.claimGroups == null || isNonEmptyText oidcDir.claimGroups)
            && lib.all isNonEmptyText oidcDir.requireScopes);
        message = "services.stalwart016.oidc.directory requires non-empty claimUsername, non-empty requireScopes entries, and null or non-empty claimName/claimGroups.";
      }
      {
        assertion = !oidcProv.enable || oidcProv.encryptionKeyFile != null;
        message = "services.stalwart016.oidc.provider.enable requires services.stalwart016.oidc.provider.encryptionKeyFile.";
      }
      {
        assertion = oidcProv.encryptionKeyFile == null || creds.isLiteralRuntimePath oidcProv.encryptionKeyFile;
        message = "services.stalwart016.oidc.provider.encryptionKeyFile must be a literal absolute runtime path outside the Nix store.";
      }
      {
        assertion =
          oidcProv.encryptionKeyFile
          == null
          || (creds.isSafeName oidcProv.encryptionKeyCredential
            && allKeyValueCredentialsLiteral
            && allImportCredentialsLiteral
            && oidcEncryptionKeyEntries == [expectedOidcEncryptionKeyEntry]
            && !(lib.any builtins.hasContext oidcEncryptionKeyEntries)
            && collidingCredentialEntries == []
            && !(builtins.elem oidcProv.encryptionKeyCredential effectiveImportCredentials));
        message = "services.stalwart016.oidc.provider.encryptionKeyCredential must be a literal safe name uniquely bound by LoadCredential; all credential directives on stalwart.service must use literal safe IDs without resets, specifiers, whitespace, quotes, globs, or collisions.";
      }
      {
        assertion =
          oidcProv.encryptionKeyFile
          == null
          || (config.systemd.services.stalwart.name or "stalwart.service") == "stalwart.service";
        message = "services.stalwart016.oidc.provider: systemd.services.stalwart.name must remain \"stalwart.service\" while encryptionKeyFile is bound so /run/credentials/stalwart.service/<credential> matches the unit.";
      }
      {
        assertion = lib.all isSafeRegistryProviderOp cfg.provision.registryConfig;
        message = "services.stalwart016.oidc: provision.registryConfig OidcProvider updates must use exact non-inline encryptionKey/signatureKey references (File or EnvironmentVariable) and must not partially patch secret keys.";
      }
    ];

    environment.etc."stalwart016/config.json".source = bootstrapConfig;
    environment.etc."stalwart016/apply.ndjson".source = generatedPlanFile;

    services.postgresql = mkIf postgres.createLocally {
      enable = true;
      ensureDatabases = [postgres.database];
      ensureUsers = [
        {
          name = postgres.username;
          ensureDBOwnership = true;
        }
      ];
      authentication = lib.mkAfter ''
        host ${postgres.database} ${postgres.username} 127.0.0.1/32 scram-sha-256
        host ${postgres.database} ${postgres.username} ::1/128      scram-sha-256
      '';
    };

    systemd.services.postgresql-setup.script = mkIf (postgres.createLocally && postgres.passwordFile != null) (lib.mkAfter ''
      if [ ! -r ${postgres.passwordFile} ] || [ ! -s ${postgres.passwordFile} ]; then
        echo "postgresql-setup: ${postgres.passwordFile} unreadable/empty; refusing to clear ${postgres.username} role password" >&2
        exit 1
      fi
      printf '%s\n' \
        '\set stalwart_password `cat ${postgres.passwordFile}`' \
        "ALTER ROLE ${postgres.username} WITH PASSWORD :'stalwart_password';" \
        | psql -d postgres
    '');

    users.users.stalwart016 = {
      isSystemUser = true;
      group = "stalwart016";
    };
    users.groups.stalwart016 = {};

    systemd.services.stalwart = {
      description = "Stalwart Mail Server 0.16";
      wantedBy = ["multi-user.target"];
      after = ["network.target"] ++ lib.optional postgres.createLocally "postgresql.target";
      wants = lib.optional postgres.createLocally "postgresql.target";
      bindsTo = lib.optional postgres.createLocally "postgresql.service";
      environment =
        {
          STALWART_HOSTNAME = cfg.hostname;
          HOME = "/var/lib/stalwart016";
        }
        // lib.optionalAttrs (cfg.publicUrl != null) {
          STALWART_PUBLIC_URL = cfg.publicUrl;
        };

      serviceConfig = {
        Type = "simple";
        User = "stalwart016";
        Group = "stalwart016";
        StateDirectory = "stalwart016";
        WorkingDirectory = "/var/lib/stalwart016";
        LoadCredential = loadCredentials;
        ExecStartPre =
          lib.optional (oidcProv.encryptionKeyFile != null) "${oidcEncryptionKeyCheck}"
          ++ lib.optional cfg.provision.enable
          (let
            pwFlag = "--recovery-password-file %d/${cfg.recoveryAdmin.passwordCredential}";
            healthCheckFlag =
              lib.optionalString (cfg.provision.storeHealthCheck.enable && postgres.passwordFile != null)
              "--pg-password-file %d/${postgres.passwordCredential}";
          in "${lib.getExe cfg.provisionPackage} --config ${provisionConfig} ${pwFlag} ${healthCheckFlag}");
        ExecStart = "${lib.getExe cfg.package} --config /etc/stalwart016/config.json";
        Restart = "on-failure";
        RestartSec = "5s";
        AmbientCapabilities = ["CAP_NET_BIND_SERVICE"];
        CapabilityBoundingSet = ["CAP_NET_BIND_SERVICE"];
        NoNewPrivileges = true;
        PrivateTmp = true;
        ProtectHome = true;
        ProtectSystem = "strict";
        ReadWritePaths = ["/var/lib/stalwart016"];
        # Make runtime apply inputs (e.g. the migrate_v016.py export) visible inside
        # the sandbox despite PrivateTmp/ProtectHome/ProtectSystem=strict. Without
        # this, a host path like /var/tmp/.../export.json is hidden and the recovery
        # apply dies with an unpathful "No such file or directory". `-` = optional.
        BindReadOnlyPaths = map (d: "-${d}") applyInputDirs;
      };
    };
  };
}
