{
  pkgs,
  nixpkgs,
  self,
}: let
  inherit (pkgs) lib;
  evaluate = extra:
    nixpkgs.lib.nixosSystem {
      system = pkgs.stdenv.hostPlatform.system;
      specialArgs = {inherit self;};
      modules = [./stalwart016-eval.nix extra];
    };

  configured = evaluate {
    services.stalwart016 = {
      # Simulate an earlier LDAP authentication directory in registryConfig;
      # oidc.directory must appear AFTER registryConfig so it wins.
      provision.registryConfig = [
        {
          "@type" = "update";
          object = "Authentication";
          value.directoryId = "#kanidm";
        }
      ];
      oidc = {
        directory = {
          enable = true;
          id = "kanidm-oidc";
          description = "Kanidm Stalwart WebUI";
          issuerUrl = "https://auth.example.test/oauth2/openid/stalwart-webui";
          requireAudience = "stalwart-webui";
        };
        provider = {
          enable = true;
          encryptionKeyFile = "/run/agenix/stalwart-internal-oauth-key";
        };
      };
    };
  };

  failed = eval:
    lib.filter (m: lib.hasPrefix "services.stalwart016.oidc" m)
    (map (a: a.message) (lib.filter (a: !a.assertion) eval.config.assertions));

  missingIssuer = evaluate {
    services.stalwart016.oidc.directory = {
      enable = true;
      requireAudience = "stalwart-webui";
    };
  };
  missingAudience = evaluate {
    services.stalwart016.oidc.directory = {
      enable = true;
      issuerUrl = "https://auth.example.test/oauth2/openid/stalwart-webui";
    };
  };
  missingKey = evaluate {
    services.stalwart016.oidc.provider.enable = true;
  };
  paddedKey = evaluate {
    services.stalwart016.oidc.provider = {
      enable = true;
      encryptionKeyFile = "/run/agenix/stalwart-internal-oauth-key ";
    };
  };
  storeKey = evaluate {
    services.stalwart016.oidc.provider = {
      enable = true;
      encryptionKeyFile = "/nix/store/x-oauth-key";
    };
  };
  globKey = evaluate {
    services.stalwart016.oidc.provider = {
      enable = true;
      encryptionKeyFile = "/run/agenix/key*";
    };
  };
  quotedKey = evaluate {
    services.stalwart016.oidc.provider = {
      enable = true;
      encryptionKeyFile = "/run/agenix/\"key\"";
    };
  };
  disabledProviderWithKey = evaluate {
    services.stalwart016.oidc.provider = {
      enable = false;
      encryptionKeyFile = "/run/agenix/stalwart-internal-oauth-key";
    };
  };
  disabledProviderInvalidKey = evaluate {
    services.stalwart016.oidc.provider = {
      enable = false;
      encryptionKeyFile = "/run/agenix/key*";
    };
  };
  inlineValueProviderRegistry = evaluate {
    services.stalwart016.provision.registryConfig = [
      {
        "@type" = "update";
        object = "OidcProvider";
        value = {
          anonymousClientRegistration = false;
          requireClientRegistration = true;
          encryptionKey = {
            "@type" = "Value";
            secret = "inline-secret-must-fail";
          };
        };
      }
    ];
  };
  aliasInlineProviderRegistry = evaluate {
    services.stalwart016.provision.registryConfig = [
      {
        "@type" = "update";
        object = " x:oidcprovider ";
        value.encryptionKey = {
          "@type" = "Value";
          secret = "inline-secret-must-fail";
        };
      }
    ];
  };
  nbspAliasProviderRegistry = evaluate {
    services.stalwart016.provision.registryConfig = [
      {
        "@type" = "update";
        object = builtins.fromJSON ''"\u00a0OidcProvider\u00a0"'';
        value.encryptionKey = {
          "@type" = "Value";
          secret = "inline-secret-must-fail";
        };
      }
    ];
  };
  coercedObjectProviderRegistry = evaluate {
    services.stalwart016.provision.registryConfig = [
      {
        "@type" = "update";
        object.outPath = "OidcProvider";
        value.encryptionKey = {
          "@type" = "Value";
          secret = "inline-secret-must-fail";
        };
      }
    ];
  };
  createShapedProviderRegistry = evaluate {
    services.stalwart016.provision.registryConfig = [
      {
        "@type" = "create";
        object = "OidcProvider";
        value.singleton.encryptionKey = {
          "@type" = "Value";
          secret = "inline-secret-must-fail";
        };
      }
    ];
  };
  nestedSingletonUpdateRegistry = evaluate {
    services.stalwart016.provision.registryConfig = [
      {
        "@type" = "update";
        object = "OidcProvider";
        value.singleton.encryptionKey = {
          "@type" = "Value";
          secret = "nested-placeholder-must-fail";
        };
      }
    ];
  };
  whitespaceAudienceDir = evaluate {
    services.stalwart016.oidc.directory = {
      enable = true;
      issuerUrl = "https://auth.example.test/oauth2/openid/stalwart-webui";
      requireAudience = builtins.fromJSON ''"\u00a0 "'';
    };
  };
  partialPatchProviderRegistry = evaluate {
    services.stalwart016.provision.registryConfig = [
      {
        "@type" = "update";
        object = "OidcProvider";
        value."encryptionKey/secret" = "inline-secret-must-fail";
      }
    ];
  };
  inlineSignatureKeyRegistry = evaluate {
    services.stalwart016.provision.registryConfig = [
      {
        "@type" = "update";
        object = "OidcProvider";
        value.signatureKey = {
          "@type" = "Text";
          secret = "inline-signature-must-fail";
        };
      }
    ];
  };
  partialSignatureKeyRegistry = evaluate {
    services.stalwart016.provision.registryConfig = [
      {
        "@type" = "update";
        object = "OidcProvider";
        value."signatureKey/secret" = "inline-signature-must-fail";
      }
    ];
  };
  extraFieldProviderRegistry = evaluate {
    services.stalwart016.provision.registryConfig = [
      {
        "@type" = "update";
        object = "OidcProvider";
        value.encryptionKey = {
          "@type" = "File";
          filePath = "/run/credentials/stalwart.service/internal_oauth_key";
          secret = "extra-field-must-fail";
        };
      }
    ];
  };
  validProviderRegistry = evaluate {
    services.stalwart016.provision.registryConfig = [
      {
        "@type" = "update";
        object = "OidcProvider";
        value.encryptionKey = {
          "@type" = "File";
          filePath = "/run/credentials/stalwart.service/internal_oauth_key";
        };
      }
      {
        "@type" = "update";
        object = "OidcProvider";
        id = "singleton";
        value.requireClientRegistration = false;
      }
    ];
  };
  ctxPrefix = builtins.substring 0 0 "${./stalwart016-oidc-eval.nix}";
  contextualObjectProviderRegistry = evaluate {
    services.stalwart016.provision.registryConfig = [
      {
        "@type" = "update";
        object = ctxPrefix + "OidcProvider";
        value.requireClientRegistration = true;
      }
    ];
  };
  contextualTypeProviderRegistry = evaluate {
    services.stalwart016.provision.registryConfig = [
      {
        "@type" = ctxPrefix + "update";
        object = "OidcProvider";
        value.requireClientRegistration = true;
      }
    ];
  };
  contextualIdProviderRegistry = evaluate {
    services.stalwart016.provision.registryConfig = [
      {
        "@type" = "update";
        object = "OidcProvider";
        id = ctxPrefix + "singleton";
        value.requireClientRegistration = true;
      }
    ];
  };
  unrelatedContextualRegistry = evaluate {
    services.stalwart016.provision.registryConfig = [
      {
        "@type" = "update";
        object = "Authentication";
        value.directoryId = ctxPrefix + "#kanidm";
      }
    ];
  };
  invalidIdProviderRegistry = evaluate {
    services.stalwart016.provision.registryConfig = [
      {
        "@type" = "update";
        object = "OidcProvider";
        id = "not-singleton";
        value.requireClientRegistration = false;
      }
    ];
  };
  paddedDescriptionDir = evaluate {
    services.stalwart016.oidc.directory = {
      enable = true;
      issuerUrl = "https://auth.example.test/oauth2/openid/stalwart-webui";
      requireAudience = "stalwart-webui";
      description = " Mail OIDC ";
    };
  };
  renamedStalwartUnit = evaluate {
    systemd.services.stalwart.name = lib.mkForce "renamed-stalwart.service";
    services.stalwart016.oidc.provider = {
      enable = true;
      encryptionKeyFile = "/run/agenix/stalwart-internal-oauth-key";
    };
  };
  emptyClaimsDir = evaluate {
    services.stalwart016.oidc.directory = {
      enable = true;
      issuerUrl = "https://auth.example.test/oauth2/openid/stalwart-webui";
      requireAudience = "stalwart-webui";
      claimUsername = "";
      claimName = "";
      claimGroups = "";
      requireScopes = [""];
    };
  };
  unicodeWsClaimsDir = evaluate {
    services.stalwart016.oidc.directory = {
      enable = true;
      issuerUrl = "https://auth.example.test/oauth2/openid/stalwart-webui";
      requireAudience = "stalwart-webui";
      claimUsername = builtins.fromJSON ''"\u000b"'';
      claimName = builtins.fromJSON ''"\u00a0"'';
      claimGroups = builtins.fromJSON ''"\u3000"'';
      requireScopes = [(builtins.fromJSON ''"\u00a0"'')];
    };
  };
  nullOptionalClaimsDir = evaluate {
    services.stalwart016.oidc.directory = {
      enable = true;
      issuerUrl = "https://auth.example.test/oauth2/openid/stalwart-webui";
      requireAudience = "stalwart-webui";
      claimName = null;
      claimGroups = null;
    };
  };
  collidingCred = evaluate {
    services.stalwart016 = {
      credentials.internal_oauth_key = "/run/agenix/other";
      oidc.provider = {
        enable = true;
        encryptionKeyFile = "/run/agenix/stalwart-internal-oauth-key";
      };
    };
  };
  collidingRecoveryCred = evaluate {
    services.stalwart016.oidc.provider = {
      enable = true;
      encryptionKeyFile = "/run/agenix/stalwart-internal-oauth-key";
      encryptionKeyCredential = "recovery_admin_password";
    };
  };
  collidingPgCred = evaluate {
    services.stalwart016.oidc.provider = {
      enable = true;
      encryptionKeyFile = "/run/agenix/stalwart-internal-oauth-key";
      encryptionKeyCredential = "pg_password";
    };
  };
  collidingMergedCred = evaluate {
    services.stalwart016.oidc.provider = {
      enable = true;
      encryptionKeyFile = "/run/agenix/stalwart-internal-oauth-key";
    };
    systemd.services.stalwart.serviceConfig.LoadCredential = lib.mkAfter ["internal_oauth_key:/run/agenix/unrelated"];
  };
  contextualBoundCred = evaluate {
    services.stalwart016.oidc.provider = {
      enable = true;
      encryptionKeyFile = "/run/agenix/stalwart-internal-oauth-key";
    };
    systemd.services.stalwart.serviceConfig.LoadCredential =
      lib.mkForce [(ctxPrefix + "internal_oauth_key:/run/agenix/stalwart-internal-oauth-key")];
  };
  collidingEncryptedCred = evaluate {
    services.stalwart016.oidc.provider = {
      enable = true;
      encryptionKeyFile = "/run/agenix/stalwart-internal-oauth-key";
    };
    systemd.services.stalwart.serviceConfig.LoadCredentialEncrypted = ["internal_oauth_key:/run/credstore.encrypted/unrelated"];
  };
  collidingPaddedEncryptedCred = evaluate {
    services.stalwart016.oidc.provider = {
      enable = true;
      encryptionKeyFile = "/run/agenix/stalwart-internal-oauth-key";
    };
    systemd.services.stalwart.serviceConfig.LoadCredentialEncrypted = [" internal_oauth_key:/run/credstore.encrypted/unrelated"];
  };
  resetEncryptedCred = evaluate {
    services.stalwart016.oidc.provider = {
      enable = true;
      encryptionKeyFile = "/run/agenix/stalwart-internal-oauth-key";
    };
    systemd.services.stalwart.serviceConfig.LoadCredentialEncrypted = ["" "unrelated:/run/credstore.encrypted/unrelated"];
  };
  specifierEncryptedCred = evaluate {
    services.stalwart016.oidc.provider = {
      enable = true;
      encryptionKeyFile = "/run/agenix/stalwart-internal-oauth-key";
    };
    systemd.services.stalwart.serviceConfig.LoadCredentialEncrypted = ["internal_oauth_%ikey:/run/credstore.encrypted/unrelated"];
  };
  globImportCred = evaluate {
    services.stalwart016.oidc.provider = {
      enable = true;
      encryptionKeyFile = "/run/agenix/stalwart-internal-oauth-key";
    };
    systemd.services.stalwart.serviceConfig.ImportCredential = ["internal_*"];
  };
  continuationEncryptedCred = evaluate {
    services.stalwart016.oidc.provider = {
      enable = true;
      encryptionKeyFile = "/run/agenix/stalwart-internal-oauth-key";
    };
    systemd.services.stalwart.serviceConfig.LoadCredentialEncrypted = ["other:/run/credstore.encrypted/a\\"];
  };
  disabledProvision = evaluate {
    services.stalwart016 = {
      provision.enable = false;
      oidc.directory = {
        enable = true;
        issuerUrl = "https://auth.example.test/oauth2/openid/stalwart-webui";
        requireAudience = "stalwart-webui";
      };
      oidc.provider = {
        enable = true;
        encryptionKeyFile = "/run/agenix/stalwart-internal-oauth-key";
      };
    };
  };

  fails = expr: !(builtins.tryEval (builtins.deepSeq expr true)).success;
  plan = configured.config.environment.etc."stalwart016/apply.ndjson".source;
  disabledProviderPlan = disabledProviderWithKey.config.environment.etc."stalwart016/apply.ndjson".source;
  loadCredentials = configured.config.systemd.services.stalwart.serviceConfig.LoadCredential;
  execStartPre = configured.config.systemd.services.stalwart.serviceConfig.ExecStartPre;
  disabledLoadCredentials = disabledProviderWithKey.config.systemd.services.stalwart.serviceConfig.LoadCredential;
  disabledExecStartPre = disabledProviderWithKey.config.systemd.services.stalwart.serviceConfig.ExecStartPre;
in
  assert failed configured == [];
  assert failed missingIssuer != [];
  assert failed missingAudience != [];
  assert failed missingKey != [];
  assert failed paddedKey != [];
  assert failed storeKey != [];
  assert failed globKey != [];
  assert failed quotedKey != [];
  assert failed disabledProviderWithKey == [];
  assert failed disabledProviderInvalidKey != [];
  assert failed inlineValueProviderRegistry != [];
  assert failed aliasInlineProviderRegistry != [];
  assert failed nbspAliasProviderRegistry != [];
  assert failed coercedObjectProviderRegistry != [];
  assert failed createShapedProviderRegistry != [];
  assert failed nestedSingletonUpdateRegistry != [];
  assert failed partialPatchProviderRegistry != [];
  assert failed inlineSignatureKeyRegistry != [];
  assert failed partialSignatureKeyRegistry != [];
  assert failed extraFieldProviderRegistry != [];
  assert fails inlineValueProviderRegistry.config.environment.etc."stalwart016/apply.ndjson".source.drvPath;
  assert fails aliasInlineProviderRegistry.config.environment.etc."stalwart016/apply.ndjson".source.drvPath;
  assert fails nbspAliasProviderRegistry.config.environment.etc."stalwart016/apply.ndjson".source.drvPath;
  assert fails coercedObjectProviderRegistry.config.environment.etc."stalwart016/apply.ndjson".source.drvPath;
  assert fails createShapedProviderRegistry.config.environment.etc."stalwart016/apply.ndjson".source.drvPath;
  assert fails nestedSingletonUpdateRegistry.config.environment.etc."stalwart016/apply.ndjson".source.drvPath;
  assert fails partialPatchProviderRegistry.config.environment.etc."stalwart016/apply.ndjson".source.drvPath;
  assert fails inlineSignatureKeyRegistry.config.environment.etc."stalwart016/apply.ndjson".source.drvPath;
  assert fails partialSignatureKeyRegistry.config.environment.etc."stalwart016/apply.ndjson".source.drvPath;
  assert fails extraFieldProviderRegistry.config.environment.etc."stalwart016/apply.ndjson".source.drvPath;
  assert failed validProviderRegistry == [];
  assert failed unrelatedContextualRegistry == [];
  assert failed contextualObjectProviderRegistry != [];
  assert failed contextualTypeProviderRegistry != [];
  assert failed contextualIdProviderRegistry != [];
  assert fails contextualObjectProviderRegistry.config.environment.etc."stalwart016/apply.ndjson".source.drvPath;
  assert fails contextualTypeProviderRegistry.config.environment.etc."stalwart016/apply.ndjson".source.drvPath;
  assert fails contextualIdProviderRegistry.config.environment.etc."stalwart016/apply.ndjson".source.drvPath;
  assert failed invalidIdProviderRegistry != [];
  assert fails invalidIdProviderRegistry.config.environment.etc."stalwart016/apply.ndjson".source.drvPath;
  assert failed paddedDescriptionDir != [];
  assert failed renamedStalwartUnit != [];
  assert failed emptyClaimsDir != [];
  assert failed unicodeWsClaimsDir != [];
  assert failed whitespaceAudienceDir != [];
  assert failed nullOptionalClaimsDir == [];
  assert failed collidingCred != [];
  assert failed collidingRecoveryCred != [];
  assert failed collidingPgCred != [];
  assert failed collidingMergedCred != [];
  assert failed contextualBoundCred != [];
  assert failed collidingEncryptedCred != [];
  assert failed collidingPaddedEncryptedCred != [];
  assert failed resetEncryptedCred != [];
  assert failed specifierEncryptedCred != [];
  assert failed globImportCred != [];
  assert failed continuationEncryptedCred != [];
  assert failed disabledProvision != [];
  assert builtins.elem "internal_oauth_key:/run/agenix/stalwart-internal-oauth-key" loadCredentials;
  assert builtins.length execStartPre == 2;
  assert lib.hasSuffix "stalwart016-check-oidc-encryption-key" (builtins.head execStartPre);
  assert builtins.elem "internal_oauth_key:/run/agenix/stalwart-internal-oauth-key" disabledLoadCredentials;
  assert builtins.length disabledExecStartPre == 2;
  assert lib.hasSuffix "stalwart016-check-oidc-encryption-key" (builtins.head disabledExecStartPre);
    pkgs.runCommand "stalwart016-oidc-eval" {nativeBuildInputs = [pkgs.jq];} ''
      # OIDC directory upsert matches expected 0.16 Oidc schema.
      jq -e 'select(.object == "Directory") | .value["kanidm-oidc"] == {
        "@type": "Oidc",
        description: "Kanidm Stalwart WebUI",
        issuerUrl: "https://auth.example.test/oauth2/openid/stalwart-webui",
        requireAudience: "stalwart-webui",
        requireScopes: { openid: true, email: true },
        claimUsername: "email",
        claimName: "name",
        claimGroups: null
      }' ${plan} > /dev/null

      # OIDC Authentication update comes AFTER the LDAP Authentication update in registryConfig.
      jq -s -e '[.[] | select(.object == "Authentication") | .value.directoryId] == ["#kanidm", "#kanidm-oidc"]' ${plan} > /dev/null

      # OidcProvider uses the systemd runtime credential path, never the agenix source path.
      jq -e 'select(.object == "OidcProvider") | .value == {
        anonymousClientRegistration: false,
        requireClientRegistration: true,
        encryptionKey: {
          "@type": "File",
          filePath: "/run/credentials/stalwart.service/internal_oauth_key"
        }
      }' ${plan} > /dev/null

      # Disabling oidc.provider omits the registry update while keeping LoadCredential bound.
      jq -s -e '[.[] | select(.object == "OidcProvider")] == []' ${disabledProviderPlan} > /dev/null

      if grep -Fq '/run/agenix/stalwart-internal-oauth-key' ${plan}; then
        echo "stalwart016: raw runtime oauth key path leaked into apply.ndjson" >&2
        exit 1
      fi

      # Preflight check rejects empty, whitespace-only (ASCII and Unicode), invalid UTF-8, and missing credentials.
      pre=${builtins.head execStartPre}
      mkdir -p "$TMPDIR/creds"
      printf 'valid-oauth-encryption-key\n' > "$TMPDIR/creds/internal_oauth_key"
      CREDENTIALS_DIRECTORY="$TMPDIR/creds" "$pre"
      printf 'valid-no-newline' > "$TMPDIR/creds/internal_oauth_key"
      CREDENTIALS_DIRECTORY="$TMPDIR/creds" "$pre"

      : > "$TMPDIR/creds/internal_oauth_key"
      if CREDENTIALS_DIRECTORY="$TMPDIR/creds" "$pre"; then
        echo "stalwart016: empty OIDC encryption key unexpectedly passed" >&2
        exit 1
      fi

      printf ' \t\r\n' > "$TMPDIR/creds/internal_oauth_key"
      if CREDENTIALS_DIRECTORY="$TMPDIR/creds" "$pre"; then
        echo "stalwart016: ASCII whitespace-only OIDC encryption key unexpectedly passed" >&2
        exit 1
      fi

      printf '\xc2\xa0\xe3\x80\x80\n' > "$TMPDIR/creds/internal_oauth_key"
      if CREDENTIALS_DIRECTORY="$TMPDIR/creds" "$pre"; then
        echo "stalwart016: Unicode whitespace-only OIDC encryption key unexpectedly passed" >&2
        exit 1
      fi

      printf '\xff\xfe' > "$TMPDIR/creds/internal_oauth_key"
      if CREDENTIALS_DIRECTORY="$TMPDIR/creds" "$pre"; then
        echo "stalwart016: invalid UTF-8 OIDC encryption key unexpectedly passed" >&2
        exit 1
      fi

      rm -f "$TMPDIR/creds/internal_oauth_key"
      if CREDENTIALS_DIRECTORY="$TMPDIR/creds" "$pre"; then
        echo "stalwart016: missing OIDC encryption key unexpectedly passed" >&2
        exit 1
      fi
      touch "$out"
    ''
