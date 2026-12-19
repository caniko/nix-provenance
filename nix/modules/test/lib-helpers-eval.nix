{
  pkgs,
  self,
}: let
  inherit (pkgs) lib;
  creds = self.lib.credentials;
  extApp = self.lib.externalApp;
  oauth = self.lib.oauth;
  adapter = self.lib.adapter;
  swlib = self.lib.stalwart;
  immichLib = self.lib.immich;
  ntfyLib = self.lib.ntfy;

  fails = expr: !(builtins.tryEval (builtins.deepSeq expr true)).success;

  # ---- lib.credentials -----------------------------------------------------
  mockServices = {
    "worker@" = {
      serviceConfig = {
        ExecStart = "/bin/worker";
        User = "%i";
      };
    };
    "worker@alice" = {
      overrideStrategy = "asDropin";
      serviceConfig = {
        ExecStart = "/bin/worker --user alice";
        User = "alice";
      };
    };
    "worker@dropin-unpinned" = {
      overrideStrategy = "asDropin";
      serviceConfig.ExecStart = "/bin/worker --user dropin-unpinned";
    };
    "worker@standalone" = {
      overrideStrategy = "asDropinIfExists";
      serviceConfig.ExecStart = "/bin/worker --user standalone";
    };
    "worker@bob".serviceConfig = {
      ExecStart = "/bin/worker --user bob";
      User = "other";
    };
    "orphan@alice".serviceConfig.ExecStart = "/bin/orphan";
    "plain-alice".serviceConfig = {
      ExecStart = "/bin/plain";
      User = "alice";
    };
    "pkg-backed-alice".serviceConfig = {
      ExecStart = "${pkgs.coreutils}/bin/true --version";
      User = "alice";
    };
    "reset-valid-alice".serviceConfig = {
      ExecStart = ["" "/bin/good --flag"];
      User = "alice";
    };
    "reset-continuation-alice".serviceConfig = {
      ExecStart = ["/bin/evil \\" "" "/bin/good"];
      User = "alice";
    };
    "reset-bad-prefix-alice".serviceConfig = {
      ExecStart = ["!/bin/evil" "" "/bin/good"];
      User = "alice";
    };
    "plain-priv-bang".serviceConfig = {
      ExecStart = "!/bin/plain";
      User = "alice";
    };
    "plain-priv-plus".serviceConfig = {
      ExecStart = "+/bin/plain";
      User = "alice";
    };
    "plain-quoted-bang".serviceConfig = {
      ExecStart = "\"!/bin/sh\" -c false";
      User = "alice";
    };
    "plain-specifier".serviceConfig = {
      ExecStart = "/bin/%i";
      User = "alice";
    };
    "plain-padded".serviceConfig = {
      ExecStart = " /bin/plain";
      User = "alice";
    };
    "plain-trailing-pad".serviceConfig = {
      ExecStart = "/bin/plain ";
      User = "alice";
    };
    "plain-semicolon".serviceConfig = {
      ExecStart = "/bin/true ; !/bin/sh";
      User = "alice";
    };
    "plain-root".serviceConfig.ExecStart = "/bin/plain";
    "percent@bob".serviceConfig = {
      ExecStart = "/bin/percent";
      User = "%i";
    };
    "template-specifier@".serviceConfig = {
      ExecStart = "/bin/worker";
      User = "%n";
    };
    "non-template".serviceConfig = {
      ExecStart = "/bin/worker";
      User = "%i";
    };
    "renamed-template@" = {
      name = "other@.service";
      serviceConfig = {
        ExecStart = "/bin/worker";
        User = "%i";
      };
    };
    "renamed@alice" = {
      name = "renamed@bob.service";
      serviceConfig = {
        ExecStart = "/bin/worker";
        User = "%i";
      };
    };
    "%n@".serviceConfig = {
      ExecStart = "/bin/worker";
      User = "%i";
    };
    "%n@alice".serviceConfig = {
      ExecStart = "/bin/worker";
      User = "%i";
    };
    "foo@".serviceConfig = {
      ExecStart = "/bin/worker";
      User = "alice";
    };
    "t3-runner@_worker".serviceConfig = {
      ExecStart = "/bin/worker";
      User = "_worker";
    };
    "t3-runner@_worker_pct".serviceConfig = {
      ExecStart = "/bin/worker";
      User = "%i";
    };
    "%n@_worker".serviceConfig = {
      ExecStart = "/bin/worker";
      User = "_worker";
    };
    "double@at@alice".serviceConfig = {
      ExecStart = "/bin/worker";
      User = "%i";
    };
    "@alice".serviceConfig = {
      ExecStart = "/bin/worker";
      User = "%i";
    };
    "provenance-oauth-alice-openai".serviceConfig.ExecStart = "/bin/oauth";
    "agenix-install-secrets".serviceConfig.ExecStart = "/bin/agenix-install";
    "agenix-chown".serviceConfig.ExecStart = "/bin/agenix-chown";
  };

  unitOrdering = creds.mkUnitOrdering {
    services = mockServices;
    hasRuntimeSecrets = true;
    oauthUnit = "provenance-oauth-alice-openai";
  };

  unitBinding = creds.mkUnitBinding {
    services = mockServices;
    credentials.api-token = "/run/agenix/alice-api-token";
    environment.API_TOKEN_FILE = creds.credentialDirPath "api-token";
    oauthUnit = "provenance-oauth-alice-openai.service";
  };

  manifest = creds.mkCredentialManifest {
    inherit pkgs;
    name = "test-credentials-manifest.json";
    credentials.github = "forge-github";
  };

  # ---- lib.mkTokenContract -------------------------------------------------
  validContract = self.lib.mkTokenContract {
    name = "nexus-api";
    issuer = "https://auth.example.test/oauth2/openid/nexus";
    audience = "nexus";
    principal = "svc-nexus";
    scopes = ["openid" "api.read" "api.read"];
    tokenFile = "/run/agenix/nexus-api-token";
    readGroup = "nexus-readers";
  };

  listAudContract = self.lib.mkTokenContract {
    name = "multi-aud";
    issuer = "https://auth.example.test";
    audience = ["a" "b"];
    principal = "svc-multi";
    tokenFile = "/run/secrets/multi";
  };

  # ---- lib.externalApp -----------------------------------------------------
  rauthySpec = {
    backend = "rauthy";
    displayName = "Demo App";
    loginUrl = "https://demo.example.test/login";
    accessGroup = "demo-users";
    redirectUris = ["https://demo.example.test/callback"];
    postLogoutRedirectUris = ["https://demo.example.test/"];
    allowedOrigins = ["https://demo.example.test"];
    mailServerConfigured = true;
    users = {
      alice = {
        email = "alice@example.test";
        displayName = "Alice Example";
        credential = adapter.kanidmLogin;
      };
      bob = {
        email = "bob@example.test";
        credential = adapter.passwordInitByEmail {};
      };
    };
  };

  kanidmSpec = {
    backend = "kanidm";
    displayName = "Internal App";
    confidential = true;
    redirectUris = ["https://internal.example.test/cb"];
    basicSecretFile = "/run/secrets/internal-basic";
    users.carol = {
      email = "carol@example.test";
      manageProfile = false;
      credential = adapter.kanidmLogin;
    };
  };

  rauthyClient = extApp.mkRauthyClient "demo" rauthySpec;
  kanidmClient = extApp.mkKanidmClient "internal" kanidmSpec;
  rauthySingle = extApp.mkRauthyApp "demo" rauthySpec;
  kanidmSingle = extApp.mkKanidmApp "internal" kanidmSpec;
  translated = extApp.translate {
    demo = rauthySpec;
    internal = kanidmSpec;
    disabled-app = {
      enable = false;
      backend = "rauthy";
      redirectUris = [];
    };
  };
  invalidAssertions = extApp.mkAssertions {
    bad-kanidm = {
      backend = "kanidm";
      confidential = true;
      redirectUris = [];
      users.x = {
        email = "x@example.test";
        credential = adapter.passwordInitByEmail {};
      };
    };
  };
  unackedWarnings = extApp.mkWarnings {
    unacked = rauthySpec // {mailServerConfigured = false;};
  };

  # Parseable inert public test recipients (valid Bech32 / RFC 8709 wire format;
  # same X25519 public fixture as oauth-eval.nix; zero private key material).
  testAgeRecipient = "age1luyy6j8g4689rqj2qwlu4znr3zjael48pq8tlgl5fu7l2l8r7qvqdfxaa5";
  testAgeRecipientUpper = lib.toUpper testAgeRecipient;
  testPluginRecipient = "age1yubikey1qqqqqqqqqqqqqqqqqqqqqqqqqqywyyqf";
  testUnderscorePluginRecipient = "age1review_plugin1qqqqqqqqqqqqqqqqqqqqqqqqqq8s5pn3";
  testSshKeyOnly = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBERERERERERERERERERERERERERERERERERERERERER";
  testSshRecipient = "${testSshKeyOnly} alice@atlas";
  repeatChar = n: ch: lib.concatStrings (builtins.genList (_: ch) n);

  # ---- lib.oauth -----------------------------------------------------------
  oauthManifest = oauth.mkEnrollmentManifest {
    host = "atlas";
    user = "alice";
    provider = "openai";
    profile = "opencode";
    enrollment = "work";
    recoveryRecipients = [testAgeRecipient];
  };
  oauthManifestFile = oauth.mkEnrollmentManifestFile pkgs {
    host = "atlas";
    user = "alice";
    provider = "openai";
    profile = "opencode";
    enrollment = "work";
    recoveryRecipients = [testAgeRecipient];
  };
  t3Manifest = oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/var/lib/t3";
    peers = [
      {
        environmentId = "env_atlas";
        access = "approval-required";
        urls = ["https://atlas.example.test/"];
      }
    ];
  };

  # ---- lib.immich ----------------------------------------------------------
  fakeImmich = version:
    pkgs.stdenvNoCC.mkDerivation {
      pname = "immich-fixture";
      inherit version;
      dontUnpack = true;
    };

  # ---- lib.stalwart --------------------------------------------------------
  swOidcDir = swlib.oidcDirectory {
    issuerUrl = "https://auth.example.test/oauth2/openid/stalwart-webui";
    description = "Kanidm Stalwart WebUI";
    requireAudience = "stalwart-webui";
  };
  swOidcProv = swlib.oidcProvider {
    encryptionKey = swlib.mkCredentialSecret "internal_oauth_key";
  };
in
  # Retired roborevCredentials must no longer be exported.
  assert !(self.nixosModules ? roborevCredentials);
  # lib.credentials checks
  assert creds.isLiteralRuntimePath "/run/agenix/token";
  assert lib.all (p: !(creds.isLiteralRuntimePath p)) [
    "/nix/store/secret"
    "/nix/store"
    "/"
    "/run/../secret"
    "/run/./secret"
    "/run//token"
    "/run/%d/token"
    "/run/token:other"
    "/run/token\\other"
    "relative"
    "/run/secret\nother"
    "/run/agenix/token "
    " /run/agenix/token"
    "/run/agenix/key*"
    "/run/agenix/key?"
    "/run/agenix/key[0]"
    "/run/agenix/\"key\""
    "/run/agenix/'key'"
    "/run/agenix/$KEY"
    "/run/agenix/key;other"
    ("/run/agenix/key" + builtins.fromJSON ''"\u00a0"'')
    "/run/agenix/${builtins.baseNameOf "${./lib-helpers-eval.nix}"}"
  ];
  assert builtins.hasContext "/run/agenix/${builtins.baseNameOf "${./lib-helpers-eval.nix}"}";
  assert creds.isPublicManifestPath "/nix/store/abc-manifest.json";
  assert creds.isPublicManifestPath manifest;
  assert !(creds.isPublicManifestPath "/etc/%d/bad.json");
  assert !(creds.isPublicManifestPath "/etc/$MANIFEST/bad.json");
  assert !(creds.isPublicManifestPath "/etc/bad;manifest.json");
  assert !(creds.isPublicManifestPath ("/etc/manifest.json" + builtins.fromJSON ''"\u00a0"''));
  assert !(creds.isPublicManifestPath "/etc/manifest*.json");
  assert !(creds.isPublicManifestPath "/etc/\"manifest\".json");
  assert !(creds.isPublicManifestPath ["/etc/manifest.json"]);
  assert creds.isSafeUser "alice" && !(creds.isSafeUser "Alice") && !(creds.isSafeUser "alice@host");
  assert creds.isSafeName "my-cred_1.0" && !(creds.isSafeName "..") && !(creds.isSafeName "bad/name");
  assert creds.hasService mockServices "worker@";
  assert creds.hasExecStart mockServices "worker@alice";
  assert creds.isTemplateOwned {
    services = mockServices;
    template = "worker@";
  };
  assert creds.isLiteralExecEntry "/bin/worker --flag";
  assert creds.isLiteralExecEntry "/bin/worker --url=https://atlas.example.test:8443/v1 --tags=a,b --user=alice@host";
  # Package-backed and contextual ExecStart commands are intentionally accepted
  # as long as they satisfy the strict unquoted syntactic allowlist.
  assert builtins.hasContext "${pkgs.coreutils}/bin/true --version";
  assert creds.isLiteralExecEntry "${pkgs.coreutils}/bin/true --version";
  assert creds.isInstanceOwned {
    services = mockServices;
    unit = "pkg-backed-alice";
    user = "alice";
  };
  assert creds.isInstanceOwned {
    services = mockServices;
    unit = "reset-valid-alice";
    user = "alice";
  };
  assert !(creds.isInstanceOwned {
    services = mockServices;
    unit = "reset-continuation-alice";
    user = "alice";
  });
  assert !(creds.isInstanceOwned {
    services = mockServices;
    unit = "reset-bad-prefix-alice";
    user = "alice";
  });
  assert builtins.hasContext (builtins.substring 0 0 "${./lib-helpers-eval.nix}" + "/bin/worker --flag");
  assert creds.isLiteralExecEntry (builtins.substring 0 0 "${./lib-helpers-eval.nix}" + "/bin/worker --flag");
  assert !(creds.isLiteralExecEntry "!/bin/worker");
  assert !(creds.isLiteralExecEntry "/bin/true ; /bin/false");
  assert !(creds.isLiteralExecEntry "/bin/echo x | y");
  assert !(creds.isLiteralExecEntry "/bin/echo sample > output");
  assert !(creds.isLiteralExecEntry "/bin/echo sample < input");
  assert !(creds.isLiteralExecEntry "/bin/echo x && y");
  assert !(creds.isLiteralExecEntry "/bin/echo (sub)");
  assert !(creds.isLiteralExecEntry "/bin/echo `id`");
  assert !(creds.isLiteralExecEntry "/bin/echo {a,b}");
  assert !(creds.isLiteralExecEntry "/bin/echo #comment");
  assert !(creds.isLiteralExecEntry "/bin/echo \"quoted\"");
  assert !(creds.isLiteralExecEntry "/bin/echo 'quoted'");
  assert !(creds.isLiteralExecEntry "/bin/echo %i");
  assert !(creds.isLiteralExecEntry "/bin/echo matches*");
  assert !(creds.isLiteralExecEntry "/bin/echo one\\two");
  assert !(creds.isLiteralExecEntry "/bin/echo $LANG");
  assert !(creds.isLiteralExecEntry "/bin/echo \${LANG}");
  assert !(creds.isLiteralExecEntry ("/bin/echo word" + builtins.fromJSON ''"\u00a0"''));
  assert !(creds.isTemplateOwned {
    services = mockServices;
    template = "template-specifier@";
    expectedUser = "%n";
  });
  assert !(creds.isTemplateOwned {
    services = mockServices;
    template = "non-template";
    expectedUser = "%i";
  });
  assert !(creds.isTemplateOwned {
    services = mockServices;
    template = "renamed-template@";
  });
  assert !(creds.isInstanceOwned {
    services = mockServices;
    unit = "renamed@alice";
    user = "alice";
  });
  assert !(creds.isTemplateOwned {
    services = mockServices;
    template = "%n@";
  });
  assert !(creds.isInstanceOwned {
    services = mockServices;
    unit = "%n@alice";
    user = "alice";
  });
  assert !(creds.isInstanceOwned {
    services = mockServices;
    unit = "foo@";
    user = "alice";
  });
  assert creds.isInstanceOwned {
    services = mockServices;
    unit = "t3-runner@_worker";
    user = "_worker";
  };
  assert creds.isInstanceOwned {
    services = mockServices;
    unit = "t3-runner@_worker_pct";
    user = "_worker_pct";
  };
  assert !(creds.isInstanceOwned {
    services = mockServices;
    unit = "%n@_worker";
    user = "_worker";
  });
  assert !(creds.isInstanceOwned {
    services = mockServices;
    unit = "double@at@alice";
    user = "alice";
  });
  assert !(creds.isInstanceOwned {
    services = mockServices;
    unit = "@alice";
    user = "alice";
  });
  assert creds.isInstanceOwned {
    services = mockServices;
    unit = "worker@alice";
    user = "alice";
  };
  assert !(creds.isInstanceOwned {
    services = mockServices;
    unit = "worker@bob";
    user = "bob";
  });
  assert !(creds.isInstanceOwned {
    services = mockServices;
    unit = "worker@dropin-unpinned";
    user = "dropin-unpinned";
  });
  assert !(creds.isInstanceOwned {
    services = mockServices;
    unit = "worker@standalone";
    user = "standalone";
  });
  assert !(creds.isInstanceOwned {
    services = mockServices;
    unit = "orphan@alice";
    user = "alice";
  });
  assert creds.isInstanceOwned {
    services = mockServices;
    unit = "plain-alice";
    user = "alice";
  };
  assert !(creds.isInstanceOwned {
    services = mockServices;
    unit = "plain-priv-bang";
    user = "alice";
  });
  assert !(creds.isInstanceOwned {
    services = mockServices;
    unit = "plain-priv-plus";
    user = "alice";
  });
  assert !(creds.isInstanceOwned {
    services = mockServices;
    unit = "plain-quoted-bang";
    user = "alice";
  });
  assert !(creds.isInstanceOwned {
    services = mockServices;
    unit = "plain-specifier";
    user = "alice";
  });
  assert !(creds.isInstanceOwned {
    services = mockServices;
    unit = "plain-padded";
    user = "alice";
  });
  assert !(creds.isInstanceOwned {
    services = mockServices;
    unit = "plain-trailing-pad";
    user = "alice";
  });
  assert !(creds.isInstanceOwned {
    services = mockServices;
    unit = "plain-semicolon";
    user = "alice";
  });
  assert !(creds.isInstanceOwned {
    services = mockServices;
    unit = "plain-root";
    user = null;
  });
  assert !(creds.isTemplateOwned {
    services = mockServices;
    template = "plain-root";
    expectedUser = null;
  });
  assert !(creds.isInstanceOwned {
    services = mockServices;
    unit = "plain-root";
    user = "alice";
  });
  assert !(creds.isInstanceOwned {
    services = mockServices;
    unit = "percent@bob";
    user = "alice";
  });
  assert creds.mkLoadCredential "api" "/run/agenix/api" == "api:/run/agenix/api";
  assert fails (creds.mkLoadCredential "bad/id" "/run/agenix/api");
  assert fails (creds.mkLoadCredential "api" "/nix/store/secret");
  assert fails (creds.mkLoadCredential "api" ./lib-helpers-eval.nix);
  assert fails (creds.mkLoadCredential "api" "/run/agenix/api ");
  assert fails (creds.mkLoadCredential "api" "/run/agenix/api*");
  assert fails (creds.mkLoadCredential "api" "/run/agenix/\"api\"");
  assert fails (creds.mkLoadCredential "api" "/run/agenix/${builtins.baseNameOf "${./lib-helpers-eval.nix}"}");
  assert fails (creds.mkCredentialManifest {
    inherit pkgs;
    name = "bad-val.json";
    credentials.github = "/run/agenix/github-token";
  });
  assert fails (creds.mkCredentialManifest {
    inherit pkgs;
    name = "bad-path.json";
    credentials.github = ./lib-helpers-eval.nix;
  });
  assert fails (creds.mkCredentialManifest {
    inherit pkgs;
    name = "bad-extra.json";
    credentials.github = "forge-github";
    extra.credentials = {};
  });
  assert fails (creds.mkCredentialManifest {
    inherit pkgs;
    name = "bad-schema.json";
    credentials.github = "forge-github";
    extra.schemaVersion = 99;
  });
  assert fails (creds.mkCredentialManifest {
    inherit pkgs;
    name = "../escape.json";
    credentials.github = "forge-github";
  });
  assert fails (creds.mkCredentialManifest {
    inherit pkgs;
    name = "bad-extra-outpath.json";
    credentials.github = "forge-github";
    extra.outPath = "output";
  });
  assert fails (creds.mkCredentialManifest {
    inherit pkgs;
    name = "bad-extra-tostring.json";
    credentials.github = "forge-github";
    extra.__toString = _: "output";
  });
  assert fails (creds.mkCredentialManifest {
    inherit pkgs;
    name = "bad-cred-outpath.json";
    credentials.outPath = "forge-github";
  });
  assert fails (creds.mkCredentialManifest {
    inherit pkgs;
    name = "bad-extra-path.json";
    credentials.github = "forge-github";
    extra.metadata.exampleFile = ./lib-helpers-eval.nix;
  });
  assert fails (creds.mkCredentialManifest {
    inherit pkgs;
    name = "bad-extra-context.json";
    credentials.github = "forge-github";
    extra.metadata.exampleFile = "${./lib-helpers-eval.nix}";
  });
  assert fails (creds.mkCredentialManifest {
    inherit pkgs;
    name = "bad-extra-nested-outpath.json";
    credentials.github = "forge-github";
    extra.metadata.outPath = "nested";
  });
  assert (creds.mkCredentialManifest {
    inherit pkgs;
    name = "valid-extra.json";
    credentials.github = "forge-github";
    extra = {
      service = "forge";
      flags = ["ro"];
      count = 1;
      enabled = true;
      optional = null;
    };
  })
  != null;
  assert creds.mkLoadCredentials {
    b = "/run/b";
    a = "/run/a";
  }
  == ["a:/run/a" "b:/run/b"];
  assert creds.runtimePath "svc" "tok" == "/run/credentials/svc.service/tok";
  assert creds.credentialDirPath "tok" == "%d/tok";
  assert fails (creds.runtimePath "../svc" "tok");
  assert fails (creds.runtimePath "svc" "../tok");
  assert fails (creds.credentialDirPath "../tok");
  assert fails (creds.mkLoadCredential (builtins.substring 0 0 "${./lib-helpers-eval.nix}" + "api") "/run/agenix/api");
  assert !(creds.isSafeName (builtins.substring 0 0 "${./lib-helpers-eval.nix}" + "api"));
  assert !(creds.isSafeUser (builtins.substring 0 0 "${./lib-helpers-eval.nix}" + "alice"));
  assert creds.materializationUnits mockServices == ["agenix-install-secrets.service" "agenix-chown.service"];
  assert unitOrdering.after == ["agenix-install-secrets.service" "agenix-chown.service" "provenance-oauth-alice-openai.service"];
  assert unitOrdering.wants == ["provenance-oauth-alice-openai.service"];
  assert unitOrdering.requires == ["agenix-install-secrets.service" "agenix-chown.service"];
  assert unitBinding._type == "merge";
  # lib.mkTokenContract checks
  assert validContract
  == {
    schemaVersion = 1;
    name = "nexus-api";
    issuer = "https://auth.example.test/oauth2/openid/nexus";
    audience = "nexus";
    principal = "svc-nexus";
    scopes = ["openid" "api.read"];
    tokenFile = "/run/agenix/nexus-api-token";
    readGroup = "nexus-readers";
  };
  assert listAudContract.audience == ["a" "b"] && listAudContract.readGroup == null && listAudContract.scopes == [];
  assert (self.lib.mkTokenContract {
    name = "underscore-group";
    issuer = "https://auth.example.test";
    audience = "a";
    principal = "p";
    tokenFile = "/run/agenix/tok";
    readGroup = "_nexus";
  }).readGroup
  == "_nexus";
  assert fails (self.lib.mkTokenContract {
    name = "ctx-issuer";
    issuer = builtins.substring 0 0 "${./lib-helpers-eval.nix}" + "https://auth.example.test";
    audience = "a";
    principal = "p";
    tokenFile = "/run/agenix/tok";
  });
  assert fails (self.lib.mkTokenContract {
    name = "ctx-audience";
    issuer = "https://auth.example.test";
    audience = [(builtins.substring 0 0 "${./lib-helpers-eval.nix}" + "a")];
    principal = "p";
    tokenFile = "/run/agenix/tok";
  });
  assert fails (self.lib.mkTokenContract {
    name = "ctx-principal";
    issuer = "https://auth.example.test";
    audience = "a";
    principal = builtins.substring 0 0 "${./lib-helpers-eval.nix}" + "p";
    tokenFile = "/run/agenix/tok";
  });
  assert fails (self.lib.mkTokenContract {
    name = "ctx-scope";
    issuer = "https://auth.example.test";
    audience = "a";
    principal = "p";
    scopes = [(builtins.substring 0 0 "${./lib-helpers-eval.nix}" + "openid")];
    tokenFile = "/run/agenix/tok";
  });
  assert fails (self.lib.mkTokenContract {
    name = "bad/name";
    issuer = "https://auth.example.test";
    audience = "a";
    principal = "p";
    tokenFile = "/run/agenix/tok";
  });
  assert fails (self.lib.mkTokenContract {
    name = "store-tok";
    issuer = "https://auth.example.test";
    audience = "a";
    principal = "p";
    tokenFile = "/nix/store/tok";
  });
  assert fails (self.lib.mkTokenContract {
    name = "empty-iss";
    issuer = "";
    audience = "a";
    principal = "p";
    tokenFile = "/run/agenix/tok";
  });
  assert fails (self.lib.mkTokenContract {
    name = "empty-aud";
    issuer = "https://auth.example.test";
    audience = [];
    principal = "p";
    tokenFile = "/run/agenix/tok";
  });
  assert fails (self.lib.mkTokenContract {
    name = "bad-group";
    issuer = "https://auth.example.test";
    audience = "a";
    principal = "p";
    tokenFile = "/run/agenix/tok";
    readGroup = "../root";
  });
  # lib.externalApp checks
  assert extApp.kanidmGroupOf "foo" {} == "foo-users";
  assert extApp.kanidmGroupOf "foo" {accessGroup = "custom";} == "custom";
  assert rauthyClient.name == "Demo App" && rauthyClient.enablePkce && rauthyClient.defaultScopes == rauthyClient.scopes;
  assert kanidmClient.displayName == "Internal App" && !kanidmClient.public && kanidmClient.basicSecretFile == "/run/secrets/internal-basic";
  assert rauthySingle.clients ? demo && rauthySingle.users ? "alice@example.test" && rauthySingle.groups ? demo-users;
  assert kanidmSingle.systems.oauth2 ? internal && kanidmSingle.persons == {} && kanidmSingle.groups.internal-users.members == ["carol"];
  assert lib.all (a: a.assertion) translated.assertions;
  assert translated.warnings == [];
  assert translated.rauthy.clients ? demo && !(translated.rauthy.clients ? disabled-app);
  assert translated.kanidm.systems.oauth2 ? internal;
  assert builtins.length (lib.filter (a: !a.assertion) invalidAssertions) == 3;
  assert builtins.length unackedWarnings == 1;
  assert fails (extApp.translate {
    typo = {
      backend = "kanidmm";
      redirectUris = ["https://typo.example.test/cb"];
    };
  });
  assert lib.any (a: !a.assertion && lib.hasInfix "unknown backend" a.message) (extApp.mkAssertions {
    typo = {
      backend = "kanidmm";
      redirectUris = ["https://typo.example.test/cb"];
    };
  });
  assert fails (extApp.mkKanidmClient "bad-store" (kanidmSpec // {basicSecretFile = "/nix/store/secret";}));
  assert fails (extApp.mkKanidmClient "bad-path" (kanidmSpec // {basicSecretFile = ./lib-helpers-eval.nix;}));
  assert lib.any (a: !a.assertion && lib.hasInfix "basicSecretFile" a.message) (extApp.mkAssertions {
    bad-store = kanidmSpec // {basicSecretFile = "/nix/store/secret";};
  });
  assert fails (extApp.mkRauthyApp "bad-pw-path" (rauthySpec
    // {
      users.charlie = {
        email = "charlie@example.test";
        credential = adapter.passwordFromFile {passwordFile = ./lib-helpers-eval.nix;};
      };
    }));
  assert fails (extApp.mkRauthyApp "bad-pw-store" (rauthySpec
    // {
      users.charlie = {
        email = "charlie@example.test";
        credential = adapter.passwordFromFile {passwordFile = "/nix/store/secret-pw";};
      };
    }));
  assert lib.any (a: !a.assertion && lib.hasInfix "passwordFromFile.passwordFile" a.message) (extApp.mkAssertions {
    bad-pw =
      rauthySpec
      // {
        users.charlie = {
          email = "charlie@example.test";
          credential = adapter.passwordFromFile {passwordFile = ./lib-helpers-eval.nix;};
        };
      };
  });
  # lib.oauth checks
  assert oauth.isValidEnrollmentId "work-1" && !(oauth.isValidEnrollmentId "Bad_ID");
  assert !(oauth.isValidEnrollmentId (builtins.substring 0 0 "${./lib-helpers-eval.nix}" + "work"));
  assert oauth.isValidProviderProfile "openai" "opencode" && oauth.isValidProviderProfile "google" "antigravity";
  assert !(oauth.isValidProviderProfile "openai" "drive");
  assert !(oauth.isValidProviderProfile (builtins.substring 0 0 "${./lib-helpers-eval.nix}" + "openai") "opencode");
  assert !(oauth.isValidProviderProfile "openai" (builtins.substring 0 0 "${./lib-helpers-eval.nix}" + "opencode"));
  assert oauth.unitName "alice" "work" == "provenance-oauth-alice-work";
  assert oauth.stateDirectory "alice" "work" == "/var/lib/provenance-oauth-alice-work";
  assert fails (oauth.mkEnrollmentManifest {
    host = "atlas";
    user = "alice";
    provider = "openai";
    profile = "opencode";
    enrollment = "Bad_ID";
    recoveryRecipients = [testAgeRecipient];
  });
  assert fails (oauth.mkEnrollmentManifest {
    host = "atlas";
    user = "alice";
    provider = "openai";
    profile = "opencode";
    enrollment = builtins.substring 0 0 "${./lib-helpers-eval.nix}" + "work";
    recoveryRecipients = [testAgeRecipient];
  });
  assert fails ((oauth.mkEnrollmentManifestFile pkgs {
    host = "atlas";
    user = "alice";
    provider = "openai";
    profile = "opencode";
    enrollment = "Bad_ID";
    recoveryRecipients = [testAgeRecipient];
  }).drvPath);
  assert fails ((oauth.mkEnrollmentManifestFile pkgs {
    host = "atlas";
    user = "alice";
    provider = "openai";
    profile = "opencode";
    enrollment = builtins.substring 0 0 "${./lib-helpers-eval.nix}" + "work";
    recoveryRecipients = [testAgeRecipient];
  }).drvPath);
  assert fails (oauth.mkEnrollmentManifest {
    host = builtins.substring 0 0 "${./lib-helpers-eval.nix}" + "atlas";
    user = "alice";
    provider = "openai";
    profile = "opencode";
    recoveryRecipients = [testAgeRecipient];
  });
  assert fails (oauth.mkEnrollmentManifest {
    host = "atlas";
    user = builtins.substring 0 0 "${./lib-helpers-eval.nix}" + "alice";
    provider = "openai";
    profile = "opencode";
    recoveryRecipients = [testAgeRecipient];
  });
  assert fails (oauth.mkEnrollmentManifest {
    host = "atlas";
    user = "alice";
    provider = "openai";
    profile = "opencode";
    stateDirectory = "/nix/store/bad-state";
    recoveryRecipients = [testAgeRecipient];
  });
  assert fails (oauth.mkEnrollmentManifest {
    host = "atlas";
    user = "alice";
    provider = "openai";
    profile = "opencode";
    recoveryRecipients = [(builtins.substring 0 0 "${./lib-helpers-eval.nix}" + testAgeRecipient)];
  });
  # Eval-time public recipient format guard (runtime Bech32 checksum and SSH
  # wire-format validation runs in crates/provenance-oauth/src/age_file.rs):
  # accepts lowercase/uppercase X25519, plugin names with [a-z0-9.+_-], and
  # SSH public keys, stripping SSH comments before serialization so comment text
  # cannot carry private material into the Nix store.
  assert oauth.isPublicRecoveryRecipient testAgeRecipient;
  assert oauth.isPublicRecoveryRecipient testAgeRecipientUpper;
  assert oauth.isPublicRecoveryRecipient testPluginRecipient;
  assert oauth.isPublicRecoveryRecipient testUnderscorePluginRecipient;
  assert oauth.isPublicRecoveryRecipient testSshRecipient;
  assert !(oauth.isPublicRecoveryRecipient "ssh-ed25519 A");
  assert !(oauth.isPublicRecoveryRecipient "AGE-SECRET-KEY-1TEST-MARKER");
  assert !(oauth.isPublicRecoveryRecipient "AGE-PLUGIN-YUBIKEY-1TEST-MARKER");
  assert !(oauth.isPublicRecoveryRecipient "-----BEGIN OPENSSH PRIVATE KEY-----\nTEST\n-----END OPENSSH PRIVATE KEY-----");
  assert (oauth.mkEnrollmentManifest {
    host = "atlas";
    user = "alice";
    provider = "openai";
    profile = "opencode";
    recoveryRecipients = [
      testAgeRecipient
      testAgeRecipientUpper
      testPluginRecipient
      testUnderscorePluginRecipient
      "${testSshKeyOnly} AGE-SECRET-KEY-1TEST-MARKER"
    ];
  }).recoveryRecipients
  == [
    testAgeRecipient
    testAgeRecipientUpper
    testPluginRecipient
    testUnderscorePluginRecipient
    testSshKeyOnly
  ];
  assert fails (oauth.mkEnrollmentManifest {
    host = "atlas";
    user = "alice";
    provider = "openai";
    profile = "opencode";
    recoveryRecipients = ["AGE-SECRET-KEY-1TEST-MARKER"];
  });
  assert fails ((oauth.mkEnrollmentManifestFile pkgs {
    host = "atlas";
    user = "alice";
    provider = "openai";
    profile = "opencode";
    recoveryRecipients = ["AGE-SECRET-KEY-1TEST-MARKER"];
  }).drvPath);
  assert fails (oauth.mkEnrollmentManifest {
    host = "atlas";
    user = "alice";
    provider = "openai";
    profile = "opencode";
    recoveryRecipients = ["AGE-PLUGIN-YUBIKEY-1TEST-MARKER"];
  });
  assert fails (oauth.mkEnrollmentManifest {
    host = "atlas";
    user = "alice";
    provider = "openai";
    profile = "opencode";
    recoveryRecipients = ["-----BEGIN OPENSSH PRIVATE KEY-----\nTEST\n-----END OPENSSH PRIVATE KEY-----"];
  });
  # Host, user, and non-opencode account match Rust Target::validate(); opencode allows labels with spaces.
  assert (oauth.mkEnrollmentManifest {
    host = "atlas";
    user = "alice";
    provider = "openai";
    profile = "opencode";
    account = "Work Account";
    enrollment = "work";
    recoveryRecipients = [testAgeRecipient];
  }).target.account
  == "Work Account";
  assert fails (oauth.mkEnrollmentManifest {
    host = "atlas host";
    user = "alice";
    provider = "openai";
    profile = "opencode";
    recoveryRecipients = [testAgeRecipient];
  });
  assert fails (oauth.mkEnrollmentManifest {
    host = "atlas";
    user = "alice";
    provider = "openai";
    profile = "chatgpt";
    account = "Work Account";
    recoveryRecipients = [testAgeRecipient];
  });
  assert fails (oauth.mkEnrollmentManifest {
    host = "atlas";
    user = "alice";
    provider = "openai";
    profile = "opencode";
    account = "-leading-dash";
    recoveryRecipients = [testAgeRecipient];
  });
  assert fails (oauth.mkEnrollmentManifest {
    host = "atlas";
    user = "alice";
    provider = "openai";
    profile = "opencode";
    account = "   ";
    recoveryRecipients = [testAgeRecipient];
  });
  assert oauthManifest
  == {
    version = 1;
    target = {
      host = "atlas";
      user = "alice";
      provider = "openai";
      profile = "opencode";
      account = "default";
      enrollment = "work";
    };
    stateDirectory = "/var/lib/provenance-oauth-alice-work";
    recoveryRecipients = [testAgeRecipient];
  };
  assert t3Manifest.user == "alice" && (builtins.head t3Manifest.peers).environmentId == "env_atlas";
  # lib.immich checks
  assert immichLib.provisionTokenPatch == immichLib.provisionTokenPatches.legacy;
  assert immichLib.provisionTokenPatchFor "3.1.0" == immichLib.provisionTokenPatches.legacy;
  assert immichLib.provisionTokenPatchFor "3.2.2" == immichLib.provisionTokenPatches.legacy;
  assert immichLib.provisionTokenPatchFor "3.2.3" == immichLib.provisionTokenPatches.legacy;
  assert immichLib.provisionTokenPatchFor "3.3.0" == immichLib.provisionTokenPatches.esm;
  assert (immichLib.patchPackage (fakeImmich "3.2.2")).patches == [immichLib.provisionTokenPatches.legacy];
  assert (immichLib.patchPackage (fakeImmich "3.3.0")).patches == [immichLib.provisionTokenPatches.esm];
  assert (immichLib.patchPackage ((fakeImmich "3.2.2").overrideAttrs {
    version = "3.3.0";
    __intentionallyOverridingVersion = true;
  })).patches
  == [immichLib.provisionTokenPatches.esm];
  assert ((immichLib.patchPackage (fakeImmich "3.2.2")).overrideAttrs {
    version = "3.3.0";
    __intentionallyOverridingVersion = true;
  }).patches
  == [immichLib.provisionTokenPatches.esm];
  assert ((immichLib.patchPackage (fakeImmich "3.3.0")).overrideAttrs {
    version = "3.2.3";
    __intentionallyOverridingVersion = true;
  }).patches
  == [immichLib.provisionTokenPatches.legacy];
  assert builtins.elem immichLib.provisionTokenPatches.esm (((immichLib.patchPackage pkgs.immich).overrideAttrs {
    version = "3.3.0";
    __intentionallyOverridingVersion = true;
  }).patches);
  assert builtins.elem immichLib.provisionTokenPatches.esm ((immichLib.patchPackage (pkgs.immich.overrideAttrs {
    version = "3.3.0";
    __intentionallyOverridingVersion = true;
  })).patches);
  assert (immichLib.patchPackage ((fakeImmich "3.2.2").overrideAttrs {patches = null;})).patches == [immichLib.provisionTokenPatches.legacy];
  assert builtins.elem (
    if lib.versionAtLeast pkgs.immich.version "3.3.0"
    then immichLib.provisionTokenPatches.esm
    else immichLib.provisionTokenPatches.legacy
  ) ((immichLib.patchPackage (pkgs.immich.overrideAttrs {patches = null;})).patches);
  # lib.stalwart checks
  assert swlib.credentialPath "internal_oauth_key" == "/run/credentials/stalwart.service/internal_oauth_key";
  assert fails (swlib.credentialPath "../escape");
  assert fails (swlib.mkCredentialSecret "../escape");
  assert swlib.mkCredentialSecret "internal_oauth_key"
  == {
    "@type" = "File";
    filePath = "/run/credentials/stalwart.service/internal_oauth_key";
  };
  assert swOidcDir
  == {
    "@type" = "Oidc";
    description = "Kanidm Stalwart WebUI";
    issuerUrl = "https://auth.example.test/oauth2/openid/stalwart-webui";
    requireAudience = "stalwart-webui";
    requireScopes = {
      openid = true;
      email = true;
    };
    claimUsername = "email";
    claimName = "name";
    claimGroups = null;
  };
  assert fails (swlib.oidcDirectory {
    issuerUrl = "";
    requireAudience = "stalwart-webui";
  });
  assert fails (swlib.oidcDirectory {
    issuerUrl = builtins.fromJSON ''"\u00a0 "'';
    requireAudience = "stalwart-webui";
  });
  assert fails (swlib.oidcDirectory {
    issuerUrl = "https://auth.example.test/oauth2/openid/stalwart-webui";
    requireAudience = "stalwart-webui";
    description = "";
  });
  assert fails (swlib.oidcDirectory {
    issuerUrl = "https://auth.example.test/oauth2/openid/stalwart-webui";
    requireAudience = "stalwart-webui";
    description = " Mail OIDC ";
  });
  assert fails (swlib.oidcDirectory {
    issuerUrl = "https://auth.example.test/oauth2/openid/stalwart-webui";
    requireAudience = "";
  });
  assert fails (swlib.oidcDirectory {
    issuerUrl = "https://auth.example.test/oauth2/openid/stalwart-webui";
    requireAudience = "stalwart-webui";
    claimUsername = "";
  });
  assert fails (swlib.oidcDirectory {
    issuerUrl = "https://auth.example.test/oauth2/openid/stalwart-webui";
    requireAudience = "stalwart-webui";
    claimName = "";
  });
  assert fails (swlib.oidcDirectory {
    issuerUrl = "https://auth.example.test/oauth2/openid/stalwart-webui";
    requireAudience = "stalwart-webui";
    claimGroups = "";
  });
  assert fails (swlib.oidcDirectory {
    issuerUrl = "https://auth.example.test/oauth2/openid/stalwart-webui";
    requireAudience = "stalwart-webui";
    requireScopes = ["openid" ""];
  });
  assert fails (swlib.oidcDirectory {
    issuerUrl = "https://auth.example.test/oauth2/openid/stalwart-webui";
    requireAudience = "stalwart-webui";
    claimUsername = builtins.fromJSON ''"\u000b"'';
  });
  assert fails (swlib.oidcDirectory {
    issuerUrl = "https://auth.example.test/oauth2/openid/stalwart-webui";
    requireAudience = "stalwart-webui";
    claimName = builtins.fromJSON ''"\u00a0"'';
  });
  assert fails (swlib.oidcDirectory {
    issuerUrl = "https://auth.example.test/oauth2/openid/stalwart-webui";
    requireAudience = "stalwart-webui";
    requireScopes = [(builtins.fromJSON ''"\u00a0\u3000"'')];
  });
  assert swOidcProv
  == {
    anonymousClientRegistration = false;
    requireClientRegistration = true;
    encryptionKey = {
      "@type" = "File";
      filePath = "/run/credentials/stalwart.service/internal_oauth_key";
    };
  };
  assert fails (swlib.oidcProvider {encryptionKey = null;});
  assert fails (swlib.oidcProvider {encryptionKey = {};});
  assert fails (swlib.oidcProvider {encryptionKey = {"@type" = "Bogus";};});
  assert fails (swlib.oidcProvider {encryptionKey = {"@type" = "File";};});
  assert fails (swlib.oidcProvider {
    encryptionKey = {
      "@type" = "File";
      filePath = "";
    };
  });
  assert fails (swlib.oidcProvider {
    encryptionKey = {
      "@type" = "File";
      filePath = ./lib-helpers-eval.nix;
    };
  });
  assert fails (swlib.oidcProvider {
    encryptionKey = {
      "@type" = "File";
      filePath = "/nix/store/x-oauth-key";
    };
  });
  assert fails (swlib.oidcProvider {
    encryptionKey = swlib.mkBindSecretValue "inline-oauth-key";
  });
  assert fails (swlib.oidcProvider {
    encryptionKey = {
      "@type" = "File";
      filePath = "/run/agenix/oauth-key";
      secret = "extra-field-must-fail";
    };
  });
  assert fails (swlib.oidcProvider {
    encryptionKey = {
      "@type" = "EnvironmentVariable";
      variableName = "OAUTH_KEY";
      secret = "extra-field-must-fail";
    };
  });
  assert fails (swlib.oidcProvider {
    encryptionKey = swlib.mkBindSecretEnv "BAD-NAME";
  });
  assert fails (swlib.oidcProvider {
    encryptionKey = swlib.mkBindSecretEnv (builtins.substring 0 0 "${./lib-helpers-eval.nix}" + "OAUTH_KEY");
  });
  assert fails (swlib.oidcProvider {
    encryptionKey = {
      "@type" = builtins.substring 0 0 "${./lib-helpers-eval.nix}" + "EnvironmentVariable";
      variableName = "OAUTH_KEY";
    };
  });
  assert (swlib.oidcProvider {
    encryptionKey = swlib.mkBindSecretEnv "OAUTH_KEY";
  }).encryptionKey
  == {
    "@type" = "EnvironmentVariable";
    variableName = "OAUTH_KEY";
  };
  assert fails (swlib.oidcProvider {
    encryptionKey = swlib.mkBindSecretEnv "OAUTH_KEY";
    anonymousClientRegistration = "false";
  });
  assert fails (swlib.oidcProvider {
    encryptionKey = swlib.mkBindSecretEnv "OAUTH_KEY";
    requireClientRegistration = "true";
  });
  # State directories permit ordinary path characters like spaces and brackets
  # while still rejecting Nix path literals, /nix/store, and Nix string context.
  assert (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/var/lib/T3 [work]";
    t3 = "${pkgs.coreutils}/bin/true";
    peers = [
      {
        access = "approval-required";
        urls = ["https://atlas.example.ts.net/"];
        owner = {
          host = "atlas";
          t3 = "${pkgs.coreutils}/bin/true";
          baseDir = "/var/lib/T3 [owner]";
        };
      }
    ];
  }).baseDir
  == "/var/lib/T3 [work]";
  assert builtins.hasContext
  (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/var/lib/t3";
    t3 = "${pkgs.coreutils}/bin/true";
  }).t3;
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/home/alice/.t3";
    t3 = "relative/t3";
  }));
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/home/alice/.t3";
    desktop = " ";
  }));
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/home/alice/.t3";
    peers = [
      {
        access = "approval-required";
        urls = ["https://atlas.example.ts.net/"];
        owner = {
          host = "atlas";
          t3 = "t3";
          baseDir = "/var/lib/t3-owner";
        };
      }
    ];
  }));
  assert oauth.isSafeT3OriginUrl ["http://" "https://"] "https://[::1]:8443/";
  assert oauth.isSafeT3OriginUrl ["http://" "https://"] "https://[::ffff:192.0.2.128]/";
  assert !(oauth.isSafeT3OriginUrl ["http://" "https://"] "https://[::ffff:00001]/");
  assert !(oauth.isSafeT3OriginUrl ["http://" "https://"] "https://[::8000000000000000]/");
  assert !(oauth.isSafeT3OriginUrl ["http://" "https://"] "https://[1:2:3:4:5:6:7::8]/");
  assert !(oauth.isSafeT3OriginUrl ["ws://" "wss://"] "wss://:443/");
  assert !(oauth.isSafeT3OriginUrl ["http://" "https://"] "https://atlas.example.ts.net\\evil");
  assert !(oauth.isSafeT3OriginUrl ["http://" "https://"] "https://atlas.example.ts.net:abc/");
  assert !(oauth.isSafeT3OriginUrl ["http://" "https://"] "https://atlas.example.ts.net:0/");
  assert !(oauth.isSafeT3OriginUrl ["http://" "https://"] "https://atlas.example.ts.net:65536/");
  assert !(oauth.isSafeT3OriginUrl ["http://" "https://"] "https://[not-ipv6]:8443/");
  assert !(oauth.isAbsolutePath ("/var/lib/t3" + builtins.fromJSON ''"\u009f"''));
  assert !(oauth.isRuntimeDirectoryPath ("/var/lib/t3" + builtins.fromJSON ''"\u0085"''));
  assert !(oauth.isCommandPath ("/bin/t3" + builtins.fromJSON ''"\u009f"''));
  # 2,048-byte MAX_URL_CHARS boundary matches crates/provenance-t3-enroll/src/lib.rs.
  assert oauth.isRuntimeDirectoryPath ("/" + repeatChar 2047 "a");
  assert !(oauth.isRuntimeDirectoryPath ("/" + repeatChar 2048 "a"));
  assert oauth.isCommandPath (repeatChar 2048 "a");
  assert !(oauth.isCommandPath (repeatChar 2049 "a"));
  assert oauth.isSafeT3OriginUrl ["http://" "https://"] ("https://" + repeatChar 2040 "a");
  assert !(oauth.isSafeT3OriginUrl ["http://" "https://"] ("https://" + repeatChar 2041 "a"));
  # T3 private runtime files preserve ordinary filename characters such as
  # spaces and brackets while rejecting reserved ['%', ':', '\\'], store paths,
  # and Nix string context.
  assert oauth.isT3PrivateFilePath "/run/t3/T3 [work]/pairing-code";
  assert !(oauth.isT3PrivateFilePath "/run/t3/%d/pairing-code");
  assert !(oauth.isT3PrivateFilePath "/run/t3/a:b");
  assert !(oauth.isT3PrivateFilePath "/run/t3/a\\b");
  assert !(oauth.isT3PrivateFilePath (builtins.substring 0 0 "${./lib-helpers-eval.nix}" + "/run/t3/pairing-code"));
  assert (builtins.head
    (oauth.mkT3EnrollmentManifest {
      user = "alice";
      baseDir = "/var/lib/T3 [work]";
      desktop = "/run/current-system/sw/bin/t3-code";
      peers = [
        {
          environmentId = "env_atlas";
          access = "approval-required";
          urls = ["https://atlas.example.ts.net/"];
          pairingCodeFile = "/run/t3/T3 [work]/pairing-code";
          desktop = {
            bearer = {
              httpBaseUrl = "https://atlas.example.ts.net/";
              wsBaseUrl = "wss://atlas.example.ts.net/";
              credentialFile = "/run/t3/T3 [work]/bearer-token";
            };
            ssh = {
              alias = "atlas";
              hostname = "atlas.example.ts.net";
              credentialFile = "/run/t3/T3 [work]/ssh-token";
            };
          };
        }
      ];
    }).peers).pairingCodeFile
  == "/run/t3/T3 [work]/pairing-code";
  # Credential-safe HTTP trust rules and bearer origin membership match
  # crates/provenance-t3-enroll/src/lib.rs Origin::ensure_credential_safe() and validate_desktop().
  assert oauth.canonicalT3HttpOrigin "https://ONE.example:443/" == "https://one.example";
  assert fails (oauth.canonicalT3HttpOrigin "https://example.com/path");
  assert fails (oauth.canonicalT3HttpOrigin "localhost");
  assert fails (oauth.canonicalT3HttpOrigin (builtins.substring 0 0 "${./lib-helpers-eval.nix}" + "https://example.com"));
  assert oauth.isCredentialSafeT3Origin "https://one.example/";
  assert oauth.isCredentialSafeT3Origin "http://localhost:8080/";
  assert oauth.isCredentialSafeT3Origin "http://127.0.0.1:8080/";
  assert oauth.isCredentialSafeT3Origin "http://[::1]:8080/";
  assert oauth.isCredentialSafeT3Origin "http://atlas.example.ts.net/";
  assert oauth.isCredentialSafeT3Origin "http://[fd7a:115c:a1e0::1]:8080/";
  assert !(oauth.isCredentialSafeT3Origin "http://one.example/");
  assert !(oauth.isCredentialSafeT3Origin "http://[2001:db8::1]/");
  assert oauth.isMatchingT3BearerUrls ["https://one.example"] "https://one.example/" "wss://one.example/";
  assert oauth.isMatchingT3BearerUrls ["http://localhost:8080"] "http://localhost:8080/" "ws://localhost:8080/";
  assert !(oauth.isMatchingT3BearerUrls ["https://one.example/"] "https://two.example/" "wss://two.example/");
  assert !(oauth.isMatchingT3BearerUrls ["http://one.example/"] "http://one.example/" "ws://one.example/");
  # Field-specific T3 metadata validation matches crates/provenance-t3-enroll/src/lib.rs.
  assert lib.all oauth.isValidT3Access oauth.t3AccessValues;
  assert !(oauth.isValidT3Access "manual");
  assert !(oauth.isValidT3Access (builtins.substring 0 0 "${./lib-helpers-eval.nix}" + "auto"));
  assert oauth.isValidT3OwnerHost "atlas" && oauth.isValidT3OwnerHost "::1" && oauth.isValidT3OwnerHost (repeatChar 255 "a");
  assert !(oauth.isValidT3OwnerHost "atlas office") && !(oauth.isValidT3OwnerHost "-atlas") && !(oauth.isValidT3OwnerHost "user@atlas") && !(oauth.isValidT3OwnerHost (repeatChar 256 "a"));
  assert oauth.isValidT3EnvironmentId "env_atlas" && oauth.isValidT3EnvironmentId (repeatChar 256 "a");
  assert !(oauth.isValidT3EnvironmentId "   ") && !(oauth.isValidT3EnvironmentId " env_atlas") && !(oauth.isValidT3EnvironmentId (repeatChar 257 "a"));
  assert oauth.isValidT3SshField "atlas.example.ts.net" && !(oauth.isValidT3SshField "atlas office") && !(oauth.isValidT3SshField (repeatChar 256 "a"));
  assert oauth.isValidT3User "alice" && !(oauth.isValidT3User "-alice") && !(oauth.isValidT3User "alice@host") && !(oauth.isValidT3User "alice bob");
  # Structural peer checks enforced directly by mkT3EnrollmentManifest.
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/home/alice/.t3";
    peers = [
      {
        environmentId = "env_atlas";
        access = "approval-required";
      }
    ];
  }));
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/home/alice/.t3";
    peers = [
      {
        access = "approval-required";
        urls = ["https://atlas.example.ts.net/"];
      }
    ];
  }));
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/home/alice/.t3";
    peers = [
      {
        environmentId = "env_atlas";
        access = "approval-required";
        urls = ["http://one.example/"];
      }
    ];
  }));
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/home/alice/.t3";
    peers = [
      {
        environmentId = "env_atlas";
        access = "approval-required";
        urls = ["https://atlas.example.ts.net/"];
        desktop.bearer = {
          httpBaseUrl = "https://atlas.example.ts.net/";
          wsBaseUrl = "wss://atlas.example.ts.net/";
          credentialFile = "/run/agenix/t3-bearer";
        };
      }
    ];
  }));
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/home/alice/.t3";
    desktop = "/run/current-system/sw/bin/t3-code";
    peers = [
      {
        environmentId = "env_atlas";
        access = "approval-required";
        urls = ["https://one.example/"];
        desktop.bearer = {
          httpBaseUrl = "https://two.example/";
          wsBaseUrl = "wss://two.example/";
          credentialFile = "/run/agenix/t3-bearer";
        };
      }
    ];
  }));
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/home/alice/.t3";
    peers = [
      {
        environmentId = "env_atlas";
        access = "approval-required";
        urls = ["https://atlas.example.ts.net/"];
        pairingCodeFile = "/run/agenix/t3-pair";
        owner = {
          host = "atlas";
          t3 = "/run/current-system/sw/bin/t3";
          baseDir = "/var/lib/t3-owner";
        };
      }
    ];
  }));
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/home/alice/.t3";
    peers = [
      {
        environmentId = "env_atlas";
        access = "approval-required";
        urls = ["https://one.example/"];
      }
      {
        environmentId = "env_atlas";
        access = "approval-required";
        urls = ["https://two.example/"];
      }
    ];
  }));
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/home/alice/.t3";
    peers = [
      {
        environmentId = "env_one";
        access = "approval-required";
        urls = ["https://one.example/"];
      }
      {
        environmentId = "env_two";
        access = "approval-required";
        urls = ["https://ONE.example:443"];
      }
    ];
  }));
  # Intentionally omitted environmentId remains valid for an owner-backed peer,
  # while misspelled/unknown nested fields must fail loudly rather than dropping.
  assert (builtins.head
    (oauth.mkT3EnrollmentManifest {
      user = "alice";
      baseDir = "/home/alice/.t3";
      peers = [
        {
          access = "read-only";
          urls = ["https://peer.example"];
          owner = {
            host = "peer";
            t3 = "/run/current-system/sw/bin/t3";
            baseDir = "/var/lib/t3";
          };
        }
      ];
    }).peers).environmentId
  == null;
  assert fails ((builtins.head
    (oauth.mkT3EnrollmentManifest {
      user = "alice";
      baseDir = "/home/alice/.t3";
      peers = [
        {
          environmentID = "expected";
          access = "read-only";
          urls = ["https://peer.example"];
          owner = {
            host = "peer";
            t3 = "/run/current-system/sw/bin/t3";
            baseDir = "/var/lib/t3";
          };
        }
      ];
    }).peers).environmentId);
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/home/alice/.t3";
    peers = ["not-a-peer-attrset"];
  }));
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/home/alice/.t3";
    peers = [
      {
        access = "read-only";
        urls = ["https://peer.example"];
        owner = {
          host = "peer";
          t3 = "/run/current-system/sw/bin/t3";
          baseDir = "/var/lib/t3";
          extraField = true;
        };
      }
    ];
  }));
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/home/alice/.t3";
    desktop = "/run/current-system/sw/bin/t3-code";
    peers = [
      {
        access = "read-only";
        urls = ["https://peer.example"];
        owner = {
          host = "peer";
          t3 = "/run/current-system/sw/bin/t3";
          baseDir = "/var/lib/t3";
        };
        desktop = {
          bearer = {
            httpBaseUrl = "https://peer.example/";
            wsBaseUrl = "wss://peer.example/";
          };
          unknownRoute = {};
        };
      }
    ];
  }));
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/home/alice/.t3";
    desktop = "/run/current-system/sw/bin/t3-code";
    peers = [
      {
        access = "read-only";
        urls = ["https://peer.example"];
        owner = {
          host = "peer";
          t3 = "/run/current-system/sw/bin/t3";
          baseDir = "/var/lib/t3";
        };
        desktop = {
          bearer = {
            httpBaseUrl = "https://peer.example/";
            wsBaseUrl = "wss://peer.example/";
            tokenFile = "/run/agenix/t3-bearer";
          };
        };
      }
    ];
  }));
  assert fails ((builtins.head
    (oauth.mkT3EnrollmentManifest {
      user = "alice";
      baseDir = "/home/alice/.t3";
      desktop = "/run/current-system/sw/bin/t3-code";
      peers = [
        {
          access = "read-only";
          urls = ["https://peer.example"];
          owner = {
            host = "peer";
            t3 = "/run/current-system/sw/bin/t3";
            baseDir = "/var/lib/t3";
          };
          desktop = {
            bearer = {
              httpBaseUrl = "https://peer.example/";
              wsBaseUrl = "wss://peer.example/";
            };
            ssh = {
              alias = "peer";
              hostname = "peer.example";
              user = "alice";
            };
          };
        }
      ];
    }).peers).environmentId);
  # >8 URLs, empty desktop {}, and manual-vs-owner desktop credentialFile bounds.
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/home/alice/.t3";
    peers = [
      {
        environmentId = "env_many";
        access = "approval-required";
        urls = map (i: "https://peer-${toString i}.example/") (builtins.genList (i: i + 1) 9);
      }
    ];
  }));
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/home/alice/.t3";
    desktop = "/run/current-system/sw/bin/t3-code";
    peers = [
      {
        environmentId = "env_empty_desktop";
        access = "approval-required";
        urls = ["https://peer.example/"];
        desktop = {};
      }
    ];
  }));
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/home/alice/.t3";
    desktop = "/run/current-system/sw/bin/t3-code";
    peers = [
      {
        environmentId = "env_manual_bearer_missing_cred";
        access = "approval-required";
        urls = ["https://peer.example/"];
        desktop.bearer = {
          httpBaseUrl = "https://peer.example/";
          wsBaseUrl = "wss://peer.example/";
        };
      }
    ];
  }));
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/home/alice/.t3";
    desktop = "/run/current-system/sw/bin/t3-code";
    peers = [
      {
        environmentId = "env_manual_ssh_missing_cred";
        access = "approval-required";
        urls = ["https://peer.example/"];
        desktop.ssh = {
          alias = "peer";
          hostname = "peer.example";
        };
      }
    ];
  }));
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/home/alice/.t3";
    desktop = "/run/current-system/sw/bin/t3-code";
    peers = [
      {
        access = "approval-required";
        urls = ["https://peer.example/"];
        owner = {
          host = "peer";
          t3 = "/run/current-system/sw/bin/t3";
          baseDir = "/var/lib/t3";
        };
        desktop.bearer = {
          httpBaseUrl = "https://peer.example/";
          wsBaseUrl = "wss://peer.example/";
          credentialFile = "/run/agenix/t3-bearer";
        };
      }
    ];
  }));
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/home/alice/.t3";
    desktop = "/run/current-system/sw/bin/t3-code";
    peers = [
      {
        access = "approval-required";
        urls = ["https://peer.example/"];
        owner = {
          host = "peer";
          t3 = "/run/current-system/sw/bin/t3";
          baseDir = "/var/lib/t3";
        };
        desktop.ssh = {
          alias = "peer";
          hostname = "peer.example";
          credentialFile = "/run/agenix/t3-ssh";
        };
      }
    ];
  }));
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/home/alice/.t3";
    peers = [
      {
        environmentId = "env_atlas";
        access = "manual";
        urls = ["https://atlas.example.ts.net/"];
      }
    ];
  }));
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/home/alice/.t3";
    peers = [
      {
        environmentId = "env_atlas";
        access = "approval-required";
        urls = ["https://atlas.example.ts.net/"];
        owner = {
          host = "atlas office";
          t3 = "/run/current-system/sw/bin/t3";
          baseDir = "/var/lib/t3-owner";
        };
      }
    ];
  }));
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/home/alice/.t3";
    peers = [
      {
        environmentId = " env_atlas";
        access = "approval-required";
        urls = ["https://atlas.example.ts.net/"];
      }
    ];
  }));
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/home/alice/.t3";
    desktop = "/run/current-system/sw/bin/t3-code";
    peers = [
      {
        environmentId = "env_atlas";
        access = "approval-required";
        urls = ["https://atlas.example.ts.net/"];
        desktop.ssh = {
          alias = "atlas office";
          hostname = "atlas.example.ts.net";
          credentialFile = "/run/agenix/t3-ssh";
        };
      }
    ];
  }));
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/home/alice/.t3";
    desktop = "/run/current-system/sw/bin/t3-code";
    peers = [
      {
        environmentId = "env_atlas";
        access = "approval-required";
        urls = ["https://atlas.example.ts.net/"];
        desktop.ssh = {
          alias = "atlas";
          hostname = "atlas.example.ts.net";
          username = "bob";
          credentialFile = "/run/agenix/t3-ssh";
        };
      }
    ];
  }));
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/home/alice/.t3";
    desktop = "/run/current-system/sw/bin/t3-code";
    peers = [
      {
        environmentId = "env_atlas";
        access = "approval-required";
        urls = ["https://atlas.example.ts.net/"];
        desktop.bearer = {
          httpBaseUrl = "https://atlas.example.ts.net/";
          wsBaseUrl = "wss://other.example.ts.net/";
          credentialFile = "/run/agenix/t3-bearer";
        };
      }
    ];
  }));
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/home/alice/.t3";
    desktop = "/run/current-system/sw/bin/t3-code";
    peers = [
      {
        environmentId = "env_atlas";
        access = "approval-required";
        urls = ["https://atlas.example.ts.net/"];
        desktop.bearer = {
          httpBaseUrl = "https://atlas.example.ts.net/";
          wsBaseUrl = "ws://atlas.example.ts.net/";
          credentialFile = "/run/agenix/t3-bearer";
        };
      }
    ];
  }));
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/home/alice/.t3";
    desktop = "/run/current-system/sw/bin/t3-code";
    peers = [
      {
        environmentId = "env_atlas";
        access = "approval-required";
        urls = ["https://atlas.example.ts.net/"];
        desktop.bearer = {
          httpBaseUrl = "https://atlas.example.ts.net";
          wsBaseUrl = "wss://atlas.example.ts.net";
          credentialFile = "/run/agenix/t3-bearer";
        };
      }
    ];
  }));
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/home/alice/.t3";
    desktop = "/run/current-system/sw/bin/t3-code";
    peers = [
      {
        environmentId = "env_atlas";
        access = "approval-required";
        urls = ["https://atlas.example.ts.net/"];
        desktop.bearer = {
          httpBaseUrl = "https://Atlas.example.ts.net/";
          wsBaseUrl = "wss://Atlas.example.ts.net/";
          credentialFile = "/run/agenix/t3-bearer";
        };
      }
    ];
  }));
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/home/alice/.t3";
    desktop = "/run/current-system/sw/bin/t3-code";
    peers = [
      {
        environmentId = "env_atlas";
        access = "approval-required";
        urls = ["https://atlas.example.ts.net/"];
        desktop.bearer = {
          httpBaseUrl = "https://atlas.example.ts.net:443/";
          wsBaseUrl = "wss://atlas.example.ts.net:443/";
          credentialFile = "/run/agenix/t3-bearer";
        };
      }
    ];
  }));
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/home/alice/.t3";
    desktop = "/run/current-system/sw/bin/t3-code";
    peers = [
      {
        environmentId = "env_atlas";
        access = "approval-required";
        urls = ["https://atlas.example.ts.net:8443/"];
        desktop.bearer = {
          httpBaseUrl = "https://atlas.example.ts.net:08443/";
          wsBaseUrl = "wss://atlas.example.ts.net:08443/";
          credentialFile = "/run/agenix/t3-bearer";
        };
      }
    ];
  }));
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/home/alice/.t3";
    peers = [
      {
        environmentId = "env_atlas";
        access = "approval-required";
        urls = ["https://user:secret@atlas.example.ts.net"];
      }
    ];
  }));
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/home/alice/.t3";
    peers = [
      {
        environmentId = "env_atlas";
        access = "approval-required";
        urls = [(builtins.substring 0 0 "${./lib-helpers-eval.nix}" + "https://atlas.example.ts.net")];
      }
    ];
  }));
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/home/alice/.t3";
    desktop = "/run/current-system/sw/bin/t3-code";
    peers = [
      {
        environmentId = "env_atlas";
        access = "approval-required";
        urls = ["https://atlas.example.ts.net"];
        desktop.bearer = {
          httpBaseUrl = "https://user:secret@atlas.example.ts.net/";
          wsBaseUrl = "wss://atlas.example.ts.net/";
          credentialFile = "/run/agenix/t3-bearer";
        };
      }
    ];
  }));
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/home/alice/.t3";
    desktop = "/run/current-system/sw/bin/t3-code";
    peers = [
      {
        environmentId = "env_atlas";
        access = "approval-required";
        urls = ["https://atlas.example.ts.net"];
        desktop.bearer = {
          httpBaseUrl = "https://atlas.example.ts.net/";
          wsBaseUrl = builtins.substring 0 0 "${./lib-helpers-eval.nix}" + "wss://atlas.example.ts.net/";
          credentialFile = "/run/agenix/t3-bearer";
        };
      }
    ];
  }));
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = builtins.substring 0 0 "${./lib-helpers-eval.nix}" + "alice";
    baseDir = "/home/alice/.t3";
  }));
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/home/alice/.t3";
    peers = [
      {
        environmentId = builtins.substring 0 0 "${./lib-helpers-eval.nix}" + "env_atlas";
        access = "approval-required";
        urls = ["https://atlas.example.ts.net/"];
      }
    ];
  }));
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/home/alice/.t3";
    peers = [
      {
        access = "approval-required";
        urls = ["https://atlas.example.ts.net/"];
        owner = {
          host = builtins.substring 0 0 "${./lib-helpers-eval.nix}" + "atlas";
          t3 = "/run/current-system/sw/bin/t3";
          baseDir = "/var/lib/t3-owner";
        };
      }
    ];
  }));
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/home/alice/.t3";
    desktop = "/run/current-system/sw/bin/t3-code";
    peers = [
      {
        environmentId = "env_atlas";
        access = "approval-required";
        urls = ["https://atlas.example.ts.net/"];
        desktop.ssh = {
          alias = builtins.substring 0 0 "${./lib-helpers-eval.nix}" + "atlas";
          hostname = "atlas.example.ts.net";
          credentialFile = "/run/agenix/t3-ssh";
        };
      }
    ];
  }));
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/home/alice/.t3";
    desktop = "/run/current-system/sw/bin/t3-code";
    peers = [
      {
        environmentId = "env_atlas";
        access = "approval-required";
        urls = ["https://atlas.example.ts.net/"];
        desktop.ssh = {
          alias = "atlas";
          hostname = "atlas.example.ts.net";
          port = builtins.substring 0 0 "${./lib-helpers-eval.nix}" + "22";
          credentialFile = "/run/agenix/t3-ssh";
        };
      }
    ];
  }));
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/home/alice/.t3";
    desktop = "/run/current-system/sw/bin/t3-code";
    peers = [
      {
        environmentId = "env_atlas";
        access = "approval-required";
        urls = ["https://atlas.example.ts.net/"];
        desktop.ssh = {
          alias = "atlas";
          hostname = "atlas.example.ts.net";
          port = 0;
          credentialFile = "/run/agenix/t3-ssh";
        };
      }
    ];
  }));
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/home/alice/.t3";
    desktop = "/run/current-system/sw/bin/t3-code";
    peers = [
      {
        environmentId = "env_atlas";
        access = "approval-required";
        urls = ["https://atlas.example.ts.net/"];
        desktop.ssh = {
          alias = "atlas";
          hostname = "atlas.example.ts.net";
          port = 65536;
          credentialFile = "/run/agenix/t3-ssh";
        };
      }
    ];
  }));
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = ./lib-helpers-eval.nix;
  }));
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/nix/store/x-t3-state";
  }));
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = builtins.substring 0 0 "${./lib-helpers-eval.nix}" + "/home/alice/.t3";
  }));
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/home/alice/.t3";
    peers = [
      {
        access = "approval-required";
        urls = ["https://atlas.example.ts.net/"];
        owner = {
          host = "atlas";
          t3 = "/run/current-system/sw/bin/t3";
          baseDir = ./lib-helpers-eval.nix;
        };
      }
    ];
  }));
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/home/alice/.t3";
    peers = [
      {
        access = "approval-required";
        urls = ["https://atlas.example.ts.net/"];
        owner = {
          host = "atlas";
          t3 = "/run/current-system/sw/bin/t3";
          baseDir = "/nix/store/x-t3-owner";
        };
      }
    ];
  }));
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/home/alice/.t3";
    peers = [
      {
        access = "approval-required";
        urls = ["https://atlas.example.ts.net/"];
        owner = {
          host = "atlas";
          t3 = "/run/current-system/sw/bin/t3";
          baseDir = builtins.substring 0 0 "${./lib-helpers-eval.nix}" + "/var/lib/t3-owner";
        };
      }
    ];
  }));
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/home/alice/.t3";
    t3 = ./lib-helpers-eval.nix;
  }));
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/home/alice/.t3";
    peers = [
      {
        environmentId = "env_atlas";
        access = "approval-required";
        urls = ["https://atlas.example.ts.net/"];
        pairingCodeFile = ./lib-helpers-eval.nix;
      }
    ];
  }));
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/home/alice/.t3";
    peers = [
      {
        environmentId = "env_atlas";
        access = "approval-required";
        urls = ["https://atlas.example.ts.net/"];
        pairingCodeFile = "/nix/store/x-pairing-code";
      }
    ];
  }));
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/home/alice/.t3";
    desktop = "/run/current-system/sw/bin/t3-code";
    peers = [
      {
        environmentId = "env_atlas";
        access = "approval-required";
        urls = ["https://peer.example.test/"];
        desktop.bearer = {
          httpBaseUrl = "https://peer.example.test/";
          wsBaseUrl = "wss://peer.example.test/";
          credentialFile = ./lib-helpers-eval.nix;
        };
      }
    ];
  }));
  assert fails (builtins.toJSON (oauth.mkT3EnrollmentManifest {
    user = "alice";
    baseDir = "/home/alice/.t3";
    desktop = "/run/current-system/sw/bin/t3-code";
    peers = [
      {
        environmentId = "env_atlas";
        access = "approval-required";
        urls = ["https://peer.example.test/"];
        desktop.ssh = {
          alias = "peer";
          hostname = "peer.example.test";
          credentialFile = ./lib-helpers-eval.nix;
        };
      }
    ];
  }));
  assert !(lib.hasInfix "/bin/printf" (ntfyLib.tokenGenerator {inherit pkgs;}));
    pkgs.runCommand "lib-helpers-eval" {nativeBuildInputs = [pkgs.jq pkgs.gnugrep];} ''
      jq -e '.schemaVersion == 1 and .credentials.github == "forge-github"' ${manifest} > /dev/null
      jq -e '.version == 1 and .target.enrollment == "work"' ${oauthManifestFile} > /dev/null
      test -f ${immichLib.provisionTokenPatches.legacy}
      test -f ${immichLib.provisionTokenPatches.esm}
      grep -Fq 'provision-token.command.js' ${immichLib.provisionTokenPatches.esm}
      # Execute lib.ntfy.tokenGenerator under strict bash -euo pipefail.
      token="$(bash -euo pipefail -c ${lib.escapeShellArg (ntfyLib.tokenGenerator {inherit pkgs;})})"
      printf '%s' "$token" | grep -Eq ${lib.escapeShellArg ntfyLib.tokenPattern} \
        || { echo "ntfy tokenGenerator emitted invalid token: $token" >&2; exit 1; }
      touch "$out"
    ''
