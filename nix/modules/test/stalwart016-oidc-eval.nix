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

  plan = configured.config.environment.etc."stalwart016/apply.ndjson".source;
  loadCredentials = configured.config.systemd.services.stalwart.serviceConfig.LoadCredential;
in
  assert failed configured == [];
  assert failed missingIssuer != [];
  assert failed missingAudience != [];
  assert failed missingKey != [];
  assert failed paddedKey != [];
  assert failed storeKey != [];
  assert failed collidingCred != [];
  assert failed collidingRecoveryCred != [];
  assert failed collidingPgCred != [];
  assert failed collidingMergedCred != [];
  assert failed collidingEncryptedCred != [];
  assert failed collidingPaddedEncryptedCred != [];
  assert failed resetEncryptedCred != [];
  assert failed specifierEncryptedCred != [];
  assert failed globImportCred != [];
  assert failed continuationEncryptedCred != [];
  assert failed disabledProvision != [];
  assert builtins.elem "internal_oauth_key:/run/agenix/stalwart-internal-oauth-key" loadCredentials;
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

      if grep -Fq '/run/agenix/stalwart-internal-oauth-key' ${plan}; then
        echo "stalwart016: raw runtime oauth key path leaked into apply.ndjson" >&2
        exit 1
      fi
      touch "$out"
    ''
