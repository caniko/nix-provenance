# Flake checks. Per-crate build/clippy/test, plus shared nixfmt, both module-eval
# smoke tests, the Immich patch-applies guard, and the structural guards that
# keep the TLS-feature isolation and the stripped release binary honest.
{
  pkgs,
  lib,
  nixpkgs,
  craneLib,
  src,
  self,
  system,
  packages,
  args,
  cargoArtifacts,
  identityCrossPackageSet,
  docs,
}: let
  inherit (pkgs) runCommand;

  mkClippy = pname:
    craneLib.cargoClippy (
      args.${pname}
      // {
        cargoArtifacts = cargoArtifacts.${pname};
        cargoClippyExtraArgs = "--all-targets -- --deny warnings";
      }
    );

  evalSystem = module:
    nixpkgs.lib.nixosSystem {
      inherit system;
      specialArgs = {inherit self;};
      modules = [module];
    };

  oauthEval = evalSystem ./modules/test/oauth-eval.nix;

  immichEval = evalSystem ./modules/test/immich-eval.nix;
  rauthyServerEval = evalSystem ./modules/test/rauthy-server-eval.nix;
  rauthyEval = evalSystem ./modules/test/rauthy-eval.nix;
  rauthyStateFileEval = evalSystem ./modules/test/rauthy-state-file-eval.nix;
  rauthyGeneratedEval = evalSystem ./modules/test/rauthy-generated-api-key-eval.nix;
  vikunjaEval = evalSystem ./modules/test/vikunja-eval.nix;
  vikunjaProvisionEval = evalSystem ./modules/test/vikunja-provision-eval.nix;
  ntfyEval = evalSystem ./modules/test/ntfy-eval.nix;
  forgejoEval = evalSystem ./modules/test/forgejo-eval.nix;
  forgejoGeneratedEval = evalSystem ./modules/test/forgejo-generated-eval.nix;
  stalwartEval = evalSystem ./modules/test/stalwart-eval.nix;
  stalwart016Eval = evalSystem ./modules/test/stalwart016-eval.nix;
  adapterEval = evalSystem ./modules/test/adapter-eval.nix;
  kanidmCredentialsEval = evalSystem ./modules/test/kanidm-credentials-eval.nix;
  tuwunelEval = evalSystem ./modules/test/tuwunel-eval.nix;
  windmillEval = evalSystem ./modules/test/windmill-provision-eval.nix;
  n8nEval = evalSystem ./modules/test/n8n-provision-eval.nix;
  postizEval = evalSystem ./modules/test/postiz-provision-eval.nix;
  identityCliEval = evalSystem ./modules/test/identity-cli-eval.nix;
  mailserverRelayEval = evalSystem ./modules/test/mailserver-relay-eval.nix;
  alpsEval = evalSystem ./modules/test/alps-eval.nix;
  stalwartOauthBootstrapPasswordFile = "\${XDG_RUNTIME_DIR}/agenix/stalwart_account_can";

  stalwartOauthBootstrapEval = let
    fakePackage = pkgs.writeShellScriptBin "stalwart-oauth-bootstrap" "exit 0";
  in
    lib.evalModules {
      modules = [
        ({lib, ...}: {
          options.home.packages = lib.mkOption {
            type = lib.types.listOf lib.types.package;
            default = [];
          };
          options.systemd.user.services = lib.mkOption {
            type = lib.types.attrsOf lib.types.anything;
            default = {};
          };
          options.systemd.user.paths = lib.mkOption {
            type = lib.types.attrsOf lib.types.anything;
            default = {};
          };
          options.assertions = lib.mkOption {
            type = lib.types.listOf lib.types.anything;
            default = [];
          };
        })
        (import ./modules/home/stalwart-oauth-bootstrap.nix {inherit self;})
        {
          nix-provenance.stalwart-oauth-bootstrap = {
            enable = true;
            package = fakePackage;
            accounts.can = {
              issuer = "https://mail.example.test";
              accountName = "can@example.test";
              passwordFile = stalwartOauthBootstrapPasswordFile;
              clientId = "neverlight-mail";
              redirectUri = "http://127.0.0.1:49152/callback";
              resource = "https://mail.example.test/jmap/session";
              keyringService = "neverlight-mail";
              keyringUsername = "oauth-refresh:can";
            };
          };
        }
      ];
      specialArgs = {inherit pkgs;};
    };

  githubTokenFile = "\${XDG_RUNTIME_DIR}/agenix/bot_github_token";
  githubEval = lib.evalModules {
    modules = [
      ({lib, ...}: {
        options.systemd.user = lib.genAttrs ["services" "paths" "timers"] (_:
          lib.mkOption {
            type = lib.types.attrsOf lib.types.anything;
            default = {};
          });
      })
      ({lib, ...}: {
        options.assertions = lib.mkOption {
          type = lib.types.listOf lib.types.anything;
          default = [];
        };
      })
      (import ./modules/home/github.nix {inherit self;})
      {
        nix-provenance.github = {
          enable = true;
          package = pkgs.writeShellScriptBin "github-provision" "exit 0";
          accounts = {
            owner.collaborators.bot.repositories = "owned";
            bot = {
              tokenFile = githubTokenFile;
              sshKeys.atlas.key = "ssh-ed25519 AAAA";
              acceptInvitationsFrom = ["owner"];
              after = ["owner"];
            };
            owner.tokenFile = "/run/secrets/owner-token";
          };
        };
      }
    ];
    specialArgs = {inherit pkgs;};
  };

  immichPatch = self.lib.immich.provisionTokenPatchFor pkgs.immich.version;
in
  lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
    inherit (packages) proton-vpn-auth proton-vpn-enroll-gui protonvpn-wg-confgen;
    proton-vpn-auth-clippy = mkClippy "proton-vpn-auth";
    proton-vpn-auth-test = craneLib.cargoTest (args.proton-vpn-auth
      // {
        cargoArtifacts = cargoArtifacts.proton-vpn-auth;
        nativeBuildInputs = args.proton-vpn-auth.nativeBuildInputs ++ [pkgs.python3 pkgs.util-linux pkgs.dbus pkgs.openssh];
      });
    proton-vpn-module-eval = import ./modules/test/proton-vpn-home-eval.nix {inherit pkgs self;};
    inherit (packages) deltachat-auth;
    deltachat-auth-clippy = mkClippy "deltachat-auth";
    deltachat-auth-test = craneLib.cargoTest (args.deltachat-auth
      // {
        cargoArtifacts = cargoArtifacts.deltachat-auth;
        nativeBuildInputs = args.deltachat-auth.nativeBuildInputs ++ [pkgs.python3];
      });
    mailserver-relay-eval = let
      withPasswordFile = path:
        (mailserverRelayEval.extendModules {
          modules = [{nix-provenance.mailserver-relay.passwordFile = lib.mkForce path;}];
        }).config;
      rejected = path:
        lib.any (a: !a.assertion && lib.hasPrefix "nix-provenance.mailserver-relay.passwordFile" a.message)
        (withPasswordFile path).assertions;
    in
      assert rejected null && rejected "/nix/store/fixture" && rejected "relative";
        mailserverRelayEval.config.system.build.mailserverRelayEval;
    alps-eval = let
      withoutCert = tls:
        (alpsEval.extendModules {
          modules = [
            {
              nix-provenance.alps.tls = {
                enable = tls;
                acmeHost = lib.mkForce null;
              };
            }
          ];
        }).config;
      missingHost = withoutCert true;
      http = withoutCert false;
      withManageSieve = enable: ssl: plugin:
        (alpsEval.extendModules {
          modules = [
            {
              mailserver.listeners.manageSieve = {inherit enable ssl;};
              nix-provenance.alps.plugins.manageSieve.enable = plugin;
            }
          ];
        }).config;
      sieveRejected = cfg:
        lib.any (a: !a.assertion && lib.hasPrefix "nix-provenance.alps.plugins.manageSieve" a.message) cfg.assertions;
      noDerivedSieve = cfg: !(cfg.services.alps.settings.plugin.managesieve ? server);
      noListener = withManageSieve false false true;
      implicitTls = withManageSieve true true true;
      noPlugin = withManageSieve false false false;
    in
      assert lib.any (a: !a.assertion && lib.hasPrefix "nix-provenance.alps.tls.acmeHost" a.message) missingHost.assertions;
      assert http.services.alps.settings.tls.enabled == false;
      assert !(http.systemd.services.alps.serviceConfig ? LoadCredential);
      assert sieveRejected noListener && noDerivedSieve noListener;
      assert sieveRejected implicitTls && noDerivedSieve implicitTls;
      assert !sieveRejected noPlugin && noDerivedSieve noPlugin;
        alpsEval.config.system.build.alpsEval;
    deltachat-home-eval = import ./modules/test/deltachat-home-eval.nix {inherit pkgs self;};
    fractal-home-eval = import ./modules/test/fractal-home-eval.nix {inherit pkgs self;};
  }
  // {
    # Build all crates.
    identity-cli = runCommand "identity-cli-package" {} ''
      test -x ${packages.identity-cli}/bin/forgejo-oidc-secret
      touch $out
    '';
    inherit (packages) immich-provision;
    inherit (packages) kanidm-state-render;
    inherit (packages) rauthy-provision;
    inherit (packages) rauthy-state-render;
    inherit (packages) vikunja-provision;
    inherit (packages) forgejo-provision;
    inherit (packages) github-provision;
    inherit (packages) stalwart016-provision;
    inherit (packages) stalwart-oauth-bootstrap;
    inherit (packages) tuwunel-provision;
    inherit (packages) windmill-provision;
    inherit (packages) n8n-provision;
    inherit (packages) postiz-provision;
    inherit (packages) provenance-rbw;
    inherit (packages) provenance-t3-enroll;
    inherit docs;
    site = docs;
    inherit (packages) forgejo-cli;
    inherit (packages) forgejo-cli-nushell-completion;

    # The fj application-token path must consume the token through stdin only.
    fj-module-eval = let
      tokenFile = "/tmp/nix-provenance-fj-application-token";
      codebergTokenFile = "/tmp/nix-provenance-fj-codeberg-token";
      fakeFj = pkgs.writeShellScriptBin "fj" ''
        printf '%s\n' "$@" > "$FJ_TEST_ARGS"
        cat > "$FJ_TEST_STDIN"
      '';
      evaluated = lib.evalModules {
        modules = [
          ({lib, ...}: {
            options.home.packages = lib.mkOption {
              type = lib.types.listOf lib.types.package;
              default = [];
            };
            options.systemd.user.services = lib.mkOption {
              type = lib.types.attrsOf lib.types.anything;
              default = {};
            };
            options.systemd.user.paths = lib.mkOption {
              type = lib.types.attrsOf lib.types.anything;
              default = {};
            };
            options.assertions = lib.mkOption {
              type = lib.types.listOf lib.types.anything;
              default = [];
            };
          })
          (import ./modules/home/fj.nix {inherit self;})
          {
            nix-provenance.fj = {
              enable = true;
              package = fakeFj;
              applicationToken = {
                enable = true;
                host = "codefloe.com";
                username = "can";
                inherit tokenFile;
              };
              applicationTokens.codeberg = {
                enable = true;
                host = "codeberg.org";
                username = "can";
                tokenFile = codebergTokenFile;
              };
            };
          }
        ];
        specialArgs = {inherit pkgs;};
      };
      service = evaluated.config.systemd.user.services.nix-provenance-fj-application-token;
      path = evaluated.config.systemd.user.paths.nix-provenance-fj-application-token;
      codebergService = evaluated.config.systemd.user.services.nix-provenance-fj-application-token-codeberg;
      codebergPath = evaluated.config.systemd.user.paths.nix-provenance-fj-application-token-codeberg;
    in
      assert service.Service.Type == "oneshot";
      assert builtins.elem "agenix.service" service.Unit.Wants;
      assert builtins.elem "agenix.service" service.Unit.After;
      assert path.Path.PathChanged == tokenFile;
      # A path unit after agenix.service is an ordering cycle via paths.target.
      assert !(builtins.elem "agenix.service" (path.Unit.After or []));
      assert !(builtins.elem "agenix.service" (codebergPath.Unit.After or []));
      assert codebergService.Service.Type == "oneshot";
      assert builtins.elem "agenix.service" codebergService.Unit.Wants;
      assert codebergPath.Path.PathChanged == codebergTokenFile;
      assert builtins.elem fakeFj evaluated.config.home.packages;
      assert builtins.elem packages.forgejo-cli-nushell-completion evaluated.config.home.packages;
        runCommand "fj-module-eval" {} ''
          grep -Fq ${lib.escapeShellArg tokenFile} ${service.Service.ExecStart}
          grep -Fq 'nix-provenance-fj-auth.lock' ${service.Service.ExecStart}
          grep -Fq 'flock 9' ${service.Service.ExecStart}
          grep -Fq 'auth logout codefloe.com' ${service.Service.ExecStart}
          grep -Fq ${lib.escapeShellArg codebergTokenFile} ${codebergService.Service.ExecStart}
          grep -Fq 'nix-provenance-fj-auth.lock' ${codebergService.Service.ExecStart}
          grep -Fq 'flock 9' ${codebergService.Service.ExecStart}
          grep -Fq 'auth logout codeberg.org' ${codebergService.Service.ExecStart}
          if grep -Fq 'test-application-token' ${service.Service.ExecStart}; then
            echo "fj: token leaked into the generated command" >&2
            exit 1
          fi
          printf 'test-application-token\n' > ${lib.escapeShellArg tokenFile}
          XDG_RUNTIME_DIR="$TMPDIR" \
            FJ_TEST_ARGS="$TMPDIR/args" \
            FJ_TEST_STDIN="$TMPDIR/stdin" \
            ${service.Service.ExecStart}

          test "$(sed -n '1p' "$TMPDIR/args")" = "-H"
          test "$(sed -n '2p' "$TMPDIR/args")" = "codefloe.com"
          test "$(sed -n '3p' "$TMPDIR/args")" = "auth"
          test "$(sed -n '4p' "$TMPDIR/args")" = "add-token"
          if grep -Fq 'test-application-token' "$TMPDIR/args"; then
            echo "fj: token leaked into argv" >&2
            exit 1
          fi
          printf 'test-application-token\n' > "$TMPDIR/expected"
          cmp -s "$TMPDIR/expected" "$TMPDIR/stdin"
          printf 'test-codeberg-token\n' > ${lib.escapeShellArg codebergTokenFile}
          XDG_RUNTIME_DIR="$TMPDIR" \
            FJ_TEST_ARGS="$TMPDIR/codeberg-args" \
            FJ_TEST_STDIN="$TMPDIR/codeberg-stdin" \
            ${codebergService.Service.ExecStart}
          test "$(sed -n '2p' "$TMPDIR/codeberg-args")" = "codeberg.org"
          printf 'test-codeberg-token\n' > "$TMPDIR/codeberg-expected"
          cmp -s "$TMPDIR/codeberg-expected" "$TMPDIR/codeberg-stdin"
          touch $out
        '';

    # The Antigravity token reaches each profile as a private copy, never through argv.
    antigravity-google-auth-eval = let
      tokenFile = "/tmp/nix-provenance-antigravity-google-token";
      stateDirectory = "/tmp/nix-provenance-antigravity-state";
      fakeHelper = pkgs.writeShellScriptBin "provenance-oauth" ''
        set -eu
        test "$#" = 3 && test "$1" = --config || exit 1
        case "$2" in
          /etc/provenance/oauth/user-google.json) source=${stateDirectory}/state.json ;;
          /etc/provenance/oauth/user-work.json) source=${stateDirectory}/work.json ;;
          *) exit 1 ;;
        esac
        case "$3" in
          agy-token) exec ${lib.getExe' pkgs.coreutils "cat"} "$source" ;;
          agy-keyring-entry)
            test -p /proc/self/fd/1 && test -z "''${FAIL_KEYRING_ENTRY:-}" || exit 1
            exec ${lib.getExe pkgs.jq} -c '{token:{refresh_token}}' "$source"
            ;;
          *) exit 1 ;;
        esac
      '';
      fakeKeyring = pkgs.writeShellScriptBin "oo7-cli" ''
        set -eu
        test "$1 $2" = "--prefer-collection-path /org/freedesktop/secrets/collection/login" || exit 1
        shift 2
        test "$#" = 5 && test "$4 $5" = "service=gemini username=antigravity" || exit 1
        collection="$KEYRING_DIRECTORY/default"
        if test -d "$KEYRING_DIRECTORY/login"; then collection="$KEYRING_DIRECTORY/login"; fi
        shopt -s nullglob
        items=("$collection"/*)
        case "$1" in
          search)
            test "$2 $3" = "--all --json" && test -z "''${FAIL_KEYRING_LOOKUP:-}" || exit 1
            ${lib.getExe pkgs.jq} -s 'map({secret: tojson})' /dev/null "''${items[@]}"
            ;;
          store)
            test "$2 $3" = "--replace-all Password for 'antigravity' on 'gemini'" || exit 1
            test -z "''${FAIL_KEYRING_STORE:-}" && test -z "''${entry+x}" && test -p /proc/self/fd/0 || exit 1
            cat > "$KEYRING_DIRECTORY/staged"
            test -s "$KEYRING_DIRECTORY/staged"
            rm -f -- "''${items[@]}"
            mv "$KEYRING_DIRECTORY/staged" "$collection/text_plain"
            ;;
          *) exit 1 ;;
        esac
      '';
      google = {
        configFile = "/etc/provenance/oauth/user-google.json";
        provider = "google";
        profile = "antigravity";
        package = fakeHelper;
        inherit stateDirectory;
      };
      evaluate = profileDirectories: tokenFile: enrollment: keyring:
        lib.evalModules {
          modules = [
            ({lib, ...}: {
              options.systemd.user.services = lib.mkOption {
                type = lib.types.attrsOf lib.types.anything;
                default = {};
              };
              options.systemd.user.paths = lib.mkOption {
                type = lib.types.attrsOf lib.types.anything;
                default = {};
              };
              options.assertions = lib.mkOption {
                type = lib.types.listOf lib.types.anything;
                default = [];
              };
              options.nix-provenance.oauth.accounts = lib.mkOption {
                type = lib.types.attrs;
                default = {};
              };
              options.home.activation = lib.mkOption {
                type = lib.types.attrsOf lib.types.anything;
                default = {};
              };
            })
            (import ./modules/home/antigravity.nix {inherit self;})
            {
              nix-provenance.antigravity.googleAuth = {
                enable = true;
                inherit tokenFile profileDirectories keyring;
              };
            }
            (lib.optionalAttrs (enrollment != null) {
              nix-provenance.oauth.accounts = {
                google = enrollment;
                work = enrollment // {configFile = "/etc/provenance/oauth/user-work.json";};
                drive = enrollment // {profile = "drive";};
              };
            })
          ];
          specialArgs = {
            inherit pkgs;
            lib = lib // {hm.dag.entryAfter = after: data: {inherit after data;};};
          };
        };
      profiles = ["/tmp/nix-provenance-antigravity-a" "/tmp/nix-provenance-antigravity-b"];
      evaluated = evaluate profiles tokenFile null {};
      # One profile, as T3 uses: its script must pass shellcheck too.
      single = evaluate [(builtins.head profiles)] tokenFile null {};
      enrolled = evaluate profiles null google {};
      keyring = {enable = true;};
      keyringPackage = (evaluate profiles null google keyring).config.nix-provenance.antigravity.googleAuth.keyring.package;
      keyringTestPython = pkgs.python3.withPackages (ps: [ps.dbus-python ps.pygobject3]);
      keyringConfig = (evaluate profiles null google (keyring // {package = fakeKeyring;})).config;
      keyringService = keyringConfig.systemd.user.services.nix-provenance-antigravity-google-auth.Service.ExecStart;
      keyringTemplate = lib.removeSuffix " %i" keyringConfig.systemd.user.services."nix-provenance-antigravity-google-auth@".Service.ExecStart;
      enrollmentService = enrolled.config.systemd.user.services.nix-provenance-antigravity-google-auth;
      template = enrolled.config.systemd.user.services."nix-provenance-antigravity-google-auth@";
      enrollmentPath = enrolled.config.systemd.user.paths.nix-provenance-antigravity-google-auth;
      service = evaluated.config.systemd.user.services.nix-provenance-antigravity-google-auth;
      path = evaluated.config.systemd.user.paths.nix-provenance-antigravity-google-auth;
    in
      assert lib.all (entry: entry.assertion) evaluated.config.assertions;
      assert service.Service.Type == "oneshot";
      assert builtins.elem "agenix.service" service.Unit.After;
      assert path.Path.PathChanged == tokenFile;
      assert !(builtins.elem "agenix.service" (path.Unit.After or []));
      assert lib.all (entry: entry.assertion) enrolled.config.assertions;
      assert enrollmentService.Unit.ConditionPathExists == ["|${stateDirectory}/state.json"];
      assert enrollmentPath.Path.PathChanged == ["${stateDirectory}/state.json"];
      assert enrolled.config.home.activation.provenanceAntigravity.after == ["reloadSystemd"];
      assert !(evaluated.config.home.activation ? provenanceAntigravity);
      assert lib.hasSuffix " %i" template.Service.ExecStart;
      assert !(lib.all (entry: entry.assertion) (evaluate profiles tokenFile google {}).config.assertions);
      assert !(lib.all (entry: entry.assertion) (evaluate profiles null null {}).config.assertions);
      assert lib.all (entry: entry.assertion) keyringConfig.assertions;
      assert !(lib.all (entry: entry.assertion) (evaluate profiles tokenFile null keyring).config.assertions);
      assert keyringService == keyringTemplate;
        runCommand "antigravity-google-auth-eval" {nativeBuildInputs = [pkgs.dbus keyringTestPython];} ''
          # Exercise the packaged CLI against a private Secret Service as well as the installer stub.
          python3 -B ${./modules/test/antigravity-secret-service.py} ${lib.getExe' keyringPackage "oo7-cli"}
          export XDG_STATE_HOME="$TMPDIR/state"
          selection="$XDG_STATE_HOME/nix-provenance/antigravity-selection"
          test -x ${single.config.systemd.user.services.nix-provenance-antigravity-google-auth.Service.ExecStart}
          exec_start=${service.Service.ExecStart}
          if grep -Fq 'test-refresh-token' "$exec_start"; then
            echo "antigravity: token leaked into the generated command" >&2
            exit 1
          fi
          a=/tmp/nix-provenance-antigravity-a/antigravity-acp/acp_token.json
          b=/tmp/nix-provenance-antigravity-b/antigravity-acp/acp_token.json
          native_a="$(dirname "$a")/antigravity-oauth-token"
          native_b="$(dirname "$b")/antigravity-oauth-token"
          for invalid in '{"client_id":"id","client_secret":"secret"}' '{"client_id":"id","client_secret":"secret","refresh_token":7}'; do
            printf '%s' "$invalid" > ${lib.escapeShellArg tokenFile}
            if "$exec_start" 2>/dev/null; then
              echo "antigravity: accepted a token without a refresh grant: $invalid" >&2
              exit 1
            fi
          done
          test ! -e "$a"
          test ! -e "$native_a"
          printf '{"client_id":"id","client_secret":"secret","refresh_token":"test-refresh-token"}' > ${lib.escapeShellArg tokenFile}
          "$exec_start"
          cmp -s ${lib.escapeShellArg tokenFile} "$a"
          cmp -s ${lib.escapeShellArg tokenFile} "$b"
          test "$(stat -c %a "$a")" = 600
          test "$(stat -c %a "$(dirname "$a")")" = 700
          printf '%s\n' '{"auth_method":"consumer","token":{"token_type":"Bearer","refresh_token":"test-refresh-token"}}' > "$TMPDIR/expected-native"
          cmp "$TMPDIR/expected-native" "$native_a"
          cmp "$TMPDIR/expected-native" "$native_b"
          test "$(stat -c %a "$native_a")" = 600
           # agy can rewrite its private copy without changing the source.
           printf '{"client_id":"id","client_secret":"secret","refresh_token":"test-refresh-token","access_token":"agy-fixture"}' > "$a"
           printf '{"auth_method":"consumer","token":{"token_type":"Bearer","refresh_token":"test-refresh-token","access_token":"native-fixture"}}' > "$native_a"
           rm -- "$native_b"
           inode=$(stat -c %i "$a")
           native_inode=$(stat -c %i "$native_a")
           "$exec_start"
           test "$(stat -c %i "$a")" = "$inode"
           test "$(stat -c %i "$native_a")" = "$native_inode"
           grep -q 'agy-fixture' "$a"
           grep -q 'native-fixture' "$native_a"
           cmp "$TMPDIR/expected-native" "$native_b"
           # Stale, corrupt, loose-mode, or symlinked native copies are repaired even when acp_token.json matches.
           for bad_native in \
             '{"auth_method":"consumer","token":{"token_type":"Bearer","refresh_token":"stale"}}' \
             '{"auth_method":"business","token":{"token_type":"Bearer","refresh_token":"test-refresh-token"}}' \
             '{"auth_method":"consumer","token":{"refresh_token":"test-refresh-token"}}' \
             'not-json'; do
             printf '%s' "$bad_native" > "$native_b"
             "$exec_start"
             cmp "$TMPDIR/expected-native" "$native_b"
             test "$(stat -c %a "$native_b")" = 600
           done
           chmod 644 "$native_b"
           "$exec_start"
           test "$(stat -c %a "$native_b")" = 600
           rm -- "$native_b"
           ln -s "$native_a" "$native_b"
           "$exec_start"
           test ! -L "$native_b"
           cmp "$TMPDIR/expected-native" "$native_b"

           enroll=${enrollmentService.Service.ExecStart}
           mkdir -p ${stateDirectory}
           printf '{"client_id":"id","client_secret":"secret","refresh_token":"store-fixture"}' > ${stateDirectory}/state.json
           "$enroll"
           cmp -s ${stateDirectory}/state.json "$a"
           cmp -s ${stateDirectory}/state.json "$b"
           test "$(stat -c %a "$a")" = 600
           printf '{"client_id":"id","client_secret":"secret","refresh_token":"store-fixture","access_token":"agy-store-fixture"}' > "$a"
           "$enroll"
           grep -q 'agy-store-fixture' "$a"
           # A stale grant saved back by a running agy is repaired on the next run.
           printf '{"client_id":"id","client_secret":"secret","refresh_token":"stale"}' > "$a"
           "$enroll"
            cmp -s ${stateDirectory}/state.json "$a"
            switch=${lib.escapeShellArg (lib.removeSuffix " %i" template.Service.ExecStart)}
            printf '{"client_id":"id","client_secret":"secret","refresh_token":"work-fixture"}' > ${stateDirectory}/work.json
            "$switch" work
            cmp -s ${stateDirectory}/work.json "$a"
            cmp -s ${stateDirectory}/work.json "$b"
            grep -Fq '"refresh_token":"work-fixture"' "$native_a"
            cmp "$native_a" "$native_b"
            for id in drive unknown; do
              if "$switch" "$id" 2>/dev/null; then
                echo "antigravity: accepted invalid instance $id" >&2
                exit 1
              fi
            done
            # The live pick survives the declared unit (token refresh, reactivation).
            "$enroll"
            cmp -s ${stateDirectory}/work.json "$a"
            grep -Fq '"refresh_token":"work-fixture"' "$native_a"
            # A changed declaration wins over the old pick, as does a removed pick.
            for stale in '{"enrollment":"work","declared":"previous"}' '{"enrollment":"gone","declared":"google"}'; do
              printf '%s' "$stale" > "$selection"
              "$enroll"
              cmp -s ${stateDirectory}/state.json "$a"
              grep -Fq '"refresh_token":"store-fixture"' "$native_a"
              "$switch" work
            done
            "$switch" google
            cmp -s ${stateDirectory}/state.json "$a"
            grep -Fq '"refresh_token":"store-fixture"' "$native_a"

             keyring_install=${keyringService}
             grep -Fq 'agy-keyring-entry' "$keyring_install"
             export KEYRING_DIRECTORY="$TMPDIR/keyring"
             mkdir -p "$KEYRING_DIRECTORY/default"
             default_entry="$KEYRING_DIRECTORY/default/text_plain"
             # The ordinary unit must install both profiles even before Secret Service is ready.
             rm -- "$a" "$b" "$native_a" "$native_b"
             if ! FAIL_KEYRING_LOOKUP=1 "$keyring_install" 2>"$TMPDIR/warning"; then
               cat "$TMPDIR/warning" >&2
               exit 1
             fi
             grep -Fq 'ACP profiles installed, but Secret Service keyring lookup failed (unlock it and retry)' "$TMPDIR/warning"
             cmp ${stateDirectory}/state.json "$a"
             cmp "$a" "$b"
             grep -Fq '"refresh_token":"store-fixture"' "$native_a"
             cmp "$native_a" "$native_b"
             test ! -e "$default_entry"

             # A write failure is still fatal for the ordinary unit.
             if FAIL_KEYRING_STORE=1 "$keyring_install" 2>"$TMPDIR/warning"; then
               echo 'antigravity: did not report a failed keyring write' >&2
               exit 1
             fi
             grep -Fq 'the CLI keyring entry could not be updated' "$TMPDIR/warning"
             export entry=nonsecret_value
             "$keyring_install"
             grep -Fq '"refresh_token":"store-fixture"' "$default_entry"
             FAIL_KEYRING_ENTRY=1 "$keyring_install" # Matching refresh token skips the exchange.

             # The agy item in login wins over the already-matching default item.
             login="$KEYRING_DIRECTORY/login"
             mkdir "$login"
             printf '{"token":{"refresh_token":"native-stale"}}' > "$login/text_plain_charset_utf8"
             "$keyring_install"
             test ! -e "$login/text_plain_charset_utf8"
             login_entry="$login/text_plain"
             grep -Fq '"refresh_token":"store-fixture"' "$login_entry"
             FAIL_KEYRING_ENTRY=1 "$keyring_install"
             cp "$login_entry" "$login/text_plain_charset_utf8"
             "$keyring_install"
             test ! -e "$login/text_plain_charset_utf8"

             for failure in FAIL_KEYRING_LOOKUP FAIL_KEYRING_ENTRY FAIL_KEYRING_STORE; do
               if env "$failure=1" "$keyring_install" work 2>"$TMPDIR/warning"; then
                 echo "antigravity: did not report $failure" >&2
                 exit 1
               fi
               grep -Fq 'ACP profiles installed' "$TMPDIR/warning"
               cmp -s ${stateDirectory}/work.json "$a"
               cmp -s ${stateDirectory}/work.json "$b"
               grep -Fq '"refresh_token":"store-fixture"' "$login_entry"
             done
             "$keyring_install" work
             grep -Fq '"refresh_token":"work-fixture"' "$login_entry"
             grep -Fq '"refresh_token":"store-fixture"' "$default_entry"
             "$keyring_install"
             grep -Fq '"refresh_token":"work-fixture"' "$login_entry"
             "$keyring_install" google
             grep -Fq '"refresh_token":"store-fixture"' "$login_entry"
             touch $out
        '';

    # Lint each crate against its isolated deps.
    identity-clippy = mkClippy "identity-cli";
    oauth-clippy = mkClippy "provenance-oauth";
    t3-enrollment-clippy = mkClippy "provenance-t3-enroll";
    rbw-clippy = mkClippy "provenance-rbw";
    immich-clippy = mkClippy "immich-provision";
    kanidm-state-render-clippy = mkClippy "kanidm-state-render";
    rauthy-state-render-clippy = mkClippy "rauthy-state-render";
    rauthy-clippy = mkClippy "rauthy-provision";
    vikunja-clippy = mkClippy "vikunja-provision";
    forgejo-clippy = mkClippy "forgejo-provision";
    github-provision-clippy = mkClippy "github-provision";
    stalwart016-provision-clippy = mkClippy "stalwart016-provision";
    stalwart-oauth-bootstrap-clippy = mkClippy "stalwart-oauth-bootstrap";
    tuwunel-provision-clippy = mkClippy "tuwunel-provision";
    windmill-provision-clippy = mkClippy "windmill-provision";
    n8n-provision-clippy = mkClippy "n8n-provision";
    postiz-provision-clippy = mkClippy "postiz-provision";

    # Tests: immich keeps cargoTest, rauthy keeps cargoNextest (preserved semantics).
    rbw-test = craneLib.cargoTest (
      args.provenance-rbw // {cargoArtifacts = cargoArtifacts.provenance-rbw;}
    );
    rbw-home-module-eval = import ./modules/test/rbw-home-eval.nix {inherit pkgs self;};
    identity-test = craneLib.cargoTest (
      args.identity-cli // {cargoArtifacts = cargoArtifacts.identity-cli;}
    );
    oauth-test = craneLib.cargoTest (
      args.provenance-oauth // {cargoArtifacts = cargoArtifacts.provenance-oauth;}
    );
    t3-enrollment-test = craneLib.cargoTest (
      args.provenance-t3-enroll // {cargoArtifacts = cargoArtifacts.provenance-t3-enroll;}
    );
    oauth-adapters = runCommand "oauth-adapters-test" {nativeBuildInputs = [pkgs.nodejs];} ''
      node --test ${../adapters/oauth}/adapters.test.mjs
      touch $out
    '';
    oauth-module-eval = let
      svc = oauthEval.config.systemd.services.provenance-oauth-alice-openai;
      initial = oauthEval.config.systemd.services.provenance-oauth-alice-openai-initialize;
      bindings = oauthEval.config.home-manager.users;
      drive = oauthEval.config.systemd.services.provenance-oauth-alice-drive;
      driveManifest = oauthEval.config.services.provenance.oauth.manifests.alice.drive;
      collision = oauthEval.extendModules {
        modules = [
          {
            services.provenance.oauth.users.alice.enrollments.google =
              oauthEval.config.services.provenance.oauth.users.alice.providers.google // {provider = "google";};
          }
        ];
      };
      contextualEnrollment = oauthEval.extendModules {
        modules = [
          {
            services.provenance.oauth.users.alice.providers.openai.enrollmentFile =
              lib.mkForce (builtins.substring 0 0 "${./checks.nix}" + "/run/agenix/oauth-alice-openai");
          }
        ];
      };
      traversalEnrollment = oauthEval.extendModules {
        modules = [
          {
            services.provenance.oauth.users.alice.providers.openai.enrollmentFile =
              lib.mkForce "/run/../nix/store/oauth-alice-openai";
          }
        ];
      };
      privateKeyRecipient = oauthEval.extendModules {
        modules = [
          {
            services.provenance.oauth.users.alice.providers.openai.recoveryRecipients =
              lib.mkForce ["AGE-SECRET-KEY-1TEST-MARKER"];
          }
        ];
      };
    in
      assert svc.serviceConfig.User == "alice";
      assert oauthEval.config.systemd.services.provenance-oauth-root-google.serviceConfig.User == "root";
      assert oauthEval.config.systemd.services.provenance-oauth-root-backup.serviceConfig.User == "root";
      assert oauthEval.config.services.provenance.oauth.users.root.providers.google.profile == "drive-file";
      assert lib.all (entry: entry.assertion || !(lib.hasPrefix "provenance OAuth" entry.message)) oauthEval.config.assertions;
      assert lib.any (entry: !entry.assertion && lib.hasSuffix "providers and enrollments must not share IDs." entry.message) collision.config.assertions;
      assert lib.any (entry: !entry.assertion && lib.hasPrefix "provenance OAuth enrollmentFile" entry.message) contextualEnrollment.config.assertions;
      assert lib.any (entry: !entry.assertion && lib.hasPrefix "provenance OAuth enrollmentFile" entry.message) traversalEnrollment.config.assertions;
      assert lib.any (entry: !entry.assertion && lib.hasPrefix "provenance OAuth recoveryRecipients" entry.message) privateKeyRecipient.config.assertions;
      assert !(builtins.tryEval (builtins.deepSeq privateKeyRecipient.config.services.provenance.oauth.manifests.alice.openai.drvPath true)).success;
      assert !(builtins.tryEval (builtins.deepSeq contextualEnrollment.config.systemd.services.provenance-oauth-alice-openai.serviceConfig.LoadCredential true)).success;
      assert !(builtins.tryEval (builtins.deepSeq traversalEnrollment.config.systemd.services.provenance-oauth-alice-openai.serviceConfig.LoadCredential true)).success;
      assert oauthEval.config.systemd.services.provenance-oauth-alice-google.serviceConfig.LoadCredential == ["enrollment:/run/agenix/oauth-alice-google"];
      assert !(bindings ? root);
      assert bindings.alice.nix-provenance.oauth.accounts.google.configFile == oauthEval.config.services.provenance.oauth.manifests.alice.google;
      assert bindings.alice.nix-provenance.oauth.accounts.google.stateDirectory == "/var/lib/provenance-oauth-alice-google";
      assert drive.serviceConfig.StateDirectory == "provenance-oauth-alice-drive";
      assert drive.serviceConfig.LoadCredential == ["enrollment:/run/agenix/oauth-alice-drive"];
      assert oauthEval.config.environment.etc."provenance/oauth/alice-drive.json".source == driveManifest;
      assert !(bindings.alice.nix-provenance.oauth.accounts ? drive);
      assert bindings.alice.nix-provenance.oauth.accounts.work.provider == "openai";
      assert bindings.alice.nix-provenance.oauth.accounts.work.profile == "opencode";
      assert svc.serviceConfig.StateDirectoryMode == "0700";
      assert svc.serviceConfig.LoadCredential == ["enrollment:/run/agenix/oauth-alice-openai"];
      assert !(lib.hasInfix "--initialize" svc.serviceConfig.ExecStart);
      assert lib.hasInfix "--initialize" initial.serviceConfig.ExecStart;
      assert initial.wantedBy == [];
      assert svc.unitConfig.ConditionPathExists == "/var/lib/provenance-oauth-alice-openai/state.json";
      assert oauthEval.config.systemd.paths.provenance-oauth-alice-openai.pathConfig.PathChanged == "/run/agenix/oauth-alice-openai";
        runCommand "oauth-module-eval" {} ''
          test -n ${lib.escapeShellArg (builtins.toJSON svc.serviceConfig)}
          touch $out
        '';
    oauth-home-module-eval = import ./modules/test/oauth-home-eval.nix {inherit pkgs self;};
    t3-enrollment-module-eval = let
      result = import ./modules/test/t3-enrollment-eval.nix {inherit pkgs;};
      rendered = builtins.fromJSON result.manifest;
      ownerRendered = builtins.fromJSON result.ownerManifest;
    in
      assert result.pass;
      assert rendered.user == "alice";
      assert rendered.baseDir == "/var/lib/t3-enroll";
      assert rendered.desktop == "/run/current-system/sw/bin/t3-code";
      assert builtins.length rendered.peers == 1;
      assert (builtins.head rendered.peers).environmentId == "env_atlas";
      assert (builtins.head rendered.peers).access == "approval-required";
      assert (builtins.head rendered.peers).desktop.ssh.credentialFile == "/run/credentials/provenance-t3-enroll.service/atlas-ssh-token";
      assert (builtins.head ownerRendered.peers).owner.baseDir == "/var/lib/t3-owner";
      assert (builtins.head ownerRendered.peers).desktop.bearer.credentialFile == null;
        runCommand "t3-enrollment-module-eval" {} ''
          test -f ${result.manifestFile}
          grep -Fq ${lib.escapeShellArg "/run/credentials/provenance-t3-enroll.service/atlas-code"} ${result.manifestFile}
          grep -Fq ${lib.escapeShellArg "/run/credentials/provenance-t3-enroll.service/atlas-ssh-token"} ${result.manifestFile}
          grep -Fq 'env_atlas' ${result.manifestFile}
          ! grep -Fq 'super-secret-token' ${result.manifestFile}
          touch $out
        '';
    t3-enrollment-home-module-eval = import ./modules/test/t3-enrollment-home-eval.nix {inherit pkgs;};
    lib-helpers-eval = import ./modules/test/lib-helpers-eval.nix {inherit pkgs self;};
    claude-code-home-module-eval = assert (import ./modules/test/claude-code-home-eval.nix {inherit pkgs;}).pass;
      pkgs.writeText "claude-code-home-module-eval" "ok";
    t3code-credentials-module-eval = let
      result = import ./modules/test/t3code-credentials-eval.nix {inherit pkgs;};
    in
      assert result.pass; pkgs.writeText "t3code-credentials-module-eval.json" result.manifest;
    immich-test = craneLib.cargoTest (
      args.immich-provision // {cargoArtifacts = cargoArtifacts.immich-provision;}
    );
    kanidm-state-render-test = craneLib.cargoTest (
      args.kanidm-state-render // {cargoArtifacts = cargoArtifacts.kanidm-state-render;}
    );
    rauthy-nextest = craneLib.cargoNextest (
      args.rauthy-provision // {cargoArtifacts = cargoArtifacts.rauthy-provision;}
    );
    rauthy-state-render-test = craneLib.cargoTest (
      args.rauthy-state-render // {cargoArtifacts = cargoArtifacts.rauthy-state-render;}
    );
    vikunja-test = craneLib.cargoTest (
      args.vikunja-provision
      // {
        cargoArtifacts = cargoArtifacts.vikunja-provision;
        doCheck = true;
      }
    );
    forgejo-test = craneLib.cargoTest (
      args.forgejo-provision
      // {
        cargoArtifacts = cargoArtifacts.forgejo-provision;
        doCheck = true;
      }
    );

    github-provision-test = craneLib.cargoTest (
      args.github-provision
      // {
        cargoArtifacts = cargoArtifacts.github-provision;
        doCheck = true;
      }
    );

    stalwart016-provision-test = craneLib.cargoTest (
      args.stalwart016-provision
      // {
        cargoArtifacts = cargoArtifacts.stalwart016-provision;
        doCheck = true;
      }
    );

    stalwart-oauth-bootstrap-test = craneLib.cargoTest (
      args.stalwart-oauth-bootstrap
      // {
        cargoArtifacts = cargoArtifacts.stalwart-oauth-bootstrap;
        doCheck = true;
      }
    );

    tuwunel-provision-test = craneLib.cargoTest (
      args.tuwunel-provision
      // {
        cargoArtifacts = cargoArtifacts.tuwunel-provision;
        doCheck = true;
      }
    );

    windmill-provision-test = craneLib.cargoTest (
      args.windmill-provision
      // {
        cargoArtifacts = cargoArtifacts.windmill-provision;
        doCheck = true;
      }
    );

    n8n-provision-test = craneLib.cargoTest (
      args.n8n-provision
      // {
        cargoArtifacts = cargoArtifacts.n8n-provision;
        doCheck = true;
      }
    );

    postiz-provision-test = craneLib.cargoTest (
      args.postiz-provision
      // {
        cargoArtifacts = cargoArtifacts.postiz-provision;
        doCheck = true;
      }
    );

    # Workspace-wide rustfmt.
    fmt = craneLib.cargoFmt {inherit src;};

    # Nix formatting over flake.nix + nix/ (uses the raw flake source, not the
    # Cargo-cleaned src which strips .nix files).
    nixfmt = runCommand "nix-provenance-nixfmt" {nativeBuildInputs = [pkgs.alejandra];} ''
      cp -r ${self} source
      chmod -R u+w source
      cd source
      alejandra --check flake.nix nix
      touch $out
    '';

    # Both NixOS modules must evaluate to a concrete oneshot serviceConfig.
    immich-module-eval = let
      svc = immichEval.config.systemd.services.immich-provision;
      serviceConfig = builtins.toJSON svc.serviceConfig;
    in
      runCommand "immich-module-eval" {} ''
        test -n ${lib.escapeShellArg serviceConfig}
        service=${lib.escapeShellArg serviceConfig}
        state_file=$(grep -o '/nix/store/[^ ]*immich-provision-state.json' ${svc.serviceConfig.ExecStart})
        state=$(cat "$state_file")
        printf '%s' "$service" | grep -q '/run/agenix/immich-eric-password' \
          || { echo "immich: password LoadCredential source missing" >&2; exit 1; }
        printf '%s' "$state" | grep -q '/run/credentials/immich-provision.service/password-eric' \
          || { echo "immich: rendered state must reference runtime credential path" >&2; exit 1; }
        if printf '%s' "$state" | grep -q 'immich-eric-password'; then
          echo "immich: rendered state must not contain agenix source path" >&2
          exit 1
        fi
        printf '%s' "$state" | grep -qF '"apiKeys":{"converter":{"file":"/var/lib/immich-provision/api-keys/converter","permissions":["asset.read","user.read"]}}' \
          || { echo "immich: rendered state must declare the converter API key" >&2; exit 1; }
        # An owned key is minted in its own keys-only run, with that user's session.
        grep -qF -- "--email Eric@example.com" ${svc.serviceConfig.ExecStart} \
          || { echo "immich: owned key must mint a session for its owner" >&2; exit 1; }
        keys_file=$(grep -o '/nix/store/[^ ]*immich-provision-keys.json' ${svc.serviceConfig.ExecStart})
        grep -qF '{"apiKeys":{"eric-converter":{"file":"/var/lib/immich-provision/api-keys/eric-converter","permissions":["asset.read"]}}}' "$keys_file" \
          || { echo "immich: owned key must render in a keys-only state" >&2; exit 1; }
        if printf '%s' "$state" | grep -q 'eric-converter'; then
          echo "immich: owned key must not render in the admin state" >&2
          exit 1
        fi
        touch $out
      '';

    rauthy-server-module-eval = let
      svc = rauthyServerEval.config.systemd.services.rauthy;
      serviceConfig = builtins.toJSON svc.serviceConfig;
      environment = builtins.toJSON svc.environment;
    in
      assert svc.serviceConfig.DynamicUser == false;
      assert svc.serviceConfig.User == "rauthy";
        runCommand "rauthy-server-module-eval" {} ''
          test -n ${lib.escapeShellArg serviceConfig}
          env=${lib.escapeShellArg environment}
          exec_start=${lib.escapeShellArg svc.serviceConfig.ExecStart}
          printf '%s' "$exec_start" | grep -q -- 'serve --config-file' \
            || { echo "rauthy server: ExecStart must run the Rauthy server with generated config" >&2; exit 1; }
          test -f ${rauthyServerEval.config.services.rauthy.configFile} \
            || { echo "rauthy server: generated configFile option must point to a TOML file" >&2; exit 1; }
          printf '%s' "$env" | grep -q 'PG_HOST' \
            || { echo "rauthy server: PostgreSQL environment missing when configurePostgres is enabled" >&2; exit 1; }
          printf '%s' ${lib.escapeShellArg (builtins.toJSON svc.serviceConfig.EnvironmentFile)} | grep -q '/run/secrets/rauthy-env' \
            || { echo "rauthy server: primary environmentFile missing" >&2; exit 1; }
          printf '%s' ${lib.escapeShellArg (builtins.toJSON svc.serviceConfig.EnvironmentFile)} | grep -q '/run/rauthy/generated.env' \
            || { echo "rauthy server: extra environmentFiles missing" >&2; exit 1; }
          touch $out
        '';

    rauthy-module-eval = let
      svc = rauthyEval.config.systemd.services.rauthy-provision;
      serviceConfig = builtins.toJSON rauthyEval.config.systemd.services.rauthy-provision.serviceConfig;
      restartTriggers = builtins.toJSON svc.restartTriggers;
      clients = builtins.toJSON rauthyEval.config.services.rauthy.provision.clients;
      users = builtins.toJSON rauthyEval.config.services.rauthy.provision.users;
      renderedStateFile = toString (builtins.head svc.restartTriggers);
      scopes = builtins.toJSON rauthyEval.config.services.rauthy.provision.scopes;
      userAttrs = builtins.toJSON rauthyEval.config.services.rauthy.provision.userAttributes;
    in
      # No provider-backed users here, so no onboarding poll.
      assert !(rauthyEval.config.systemd.timers ? rauthy-provision-onboarding);
      assert svc.serviceConfig.ExecReload == svc.serviceConfig.ExecStart;
        runCommand "rauthy-module-eval" {} ''
          test -n ${lib.escapeShellArg serviceConfig}
          clients=${lib.escapeShellArg clients}
          users=${lib.escapeShellArg users}
          rendered_state=$(cat ${lib.escapeShellArg renderedStateFile})
          scopes=${lib.escapeShellArg scopes}
          attrs=${lib.escapeShellArg userAttrs}
          triggers=${lib.escapeShellArg restartTriggers}
          grep -q -- '--transient-api-key' ${svc.serviceConfig.ExecStart} \
            || { echo "rauthy: transient API-key CLI flag missing from provisioner script" >&2; exit 1; }
          printf '%s' "$triggers" | grep -q 'rauthy-provision-state.json' \
            || { echo "rauthy: provisioner restartTriggers must include rendered state" >&2; exit 1; }
          printf '%s' "$clients" | grep -q '/run/rauthy-clients/demo.secret' \
            || { echo "rauthy: generatedSecretFile path missing from rendered client state" >&2; exit 1; }
          printf '%s' "$clients" | grep -q 'vikunja_groups' \
            || { echo "rauthy: custom Vikunja scope missing from client state" >&2; exit 1; }
          printf '%s' "$users" | grep -q 'preferredUsername' \
            || { echo "rauthy: preferredUsername missing from rendered user state" >&2; exit 1; }
          printf '%s' "$users" | grep -q 'Europe/Oslo' \
            || { echo "rauthy: timezone missing from rendered user state" >&2; exit 1; }
          printf '%s' "$users" | grep -q '12345' \
            || { echo "rauthy: ZIP/postal code missing from rendered user state" >&2; exit 1; }
          printf '%s' "$users" | grep -q '+4712345678' \
            || { echo "rauthy: phone missing from rendered user state" >&2; exit 1; }
          printf '%s' "$users" | grep -q 'vikunja_groups' \
            || { echo "rauthy: custom Vikunja user attribute value missing" >&2; exit 1; }
          printf '%s' "$rendered_state" | grep -q '/run/credentials/rauthy-provision.service/password-alice' \
            || { echo "rauthy: rendered users must reference runtime password credential" >&2; exit 1; }
          printf '%s' ${lib.escapeShellArg serviceConfig} | grep -q '/run/agenix/rauthy-alice-password' \
            || { echo "rauthy: password LoadCredential source missing" >&2; exit 1; }
          if printf '%s' "$rendered_state" | grep -q 'rauthy-alice-password'; then
            echo "rauthy: rendered state must not contain agenix source path" >&2
            exit 1
          fi
          printf '%s' "$scopes" | grep -q 'attrIncludeId' \
            || { echo "rauthy: custom scope attrIncludeId missing" >&2; exit 1; }
          printf '%s' "$scopes" | grep -q 'claimsAtRoot' \
            || { echo "rauthy: custom scope claimsAtRoot missing" >&2; exit 1; }
          printf '%s' "$attrs" | grep -q 'vikunja_groups' \
            || { echo "rauthy: userAttributes missing vikunja_groups" >&2; exit 1; }
          if printf '%s' "$clients" | grep -q 'clientsecret'; then
            echo "rauthy: rendered state must contain only secret paths, never client secret values" >&2
            exit 1
          fi
          touch $out
        '';

    rauthy-state-file-module-eval = let
      svc = rauthyStateFileEval.config.systemd.services.rauthy-provision;
      stateFile = toString rauthyStateFileEval.config.services.rauthy.provision.stateFile;
      restartTriggers = builtins.toJSON svc.restartTriggers;
    in
      runCommand "rauthy-state-file-module-eval" {} ''
        grep -q -- ${lib.escapeShellArg "--state ${stateFile}"} ${lib.escapeShellArg svc.serviceConfig.ExecStart} \
          || { echo "rauthy: provisioner must pass the configured services.rauthy.provision.stateFile path" >&2; exit 1; }
        triggers=${lib.escapeShellArg restartTriggers}
        printf '%s' "$triggers" | grep -q ${lib.escapeShellArg stateFile} \
          || { echo "rauthy: provisioner restartTriggers must include services.rauthy.provision.stateFile" >&2; exit 1; }
        touch $out
      '';

    rauthy-generated-api-key-module-eval = let
      bootstrapSvc = rauthyGeneratedEval.config.systemd.services.rauthy-bootstrap-api-key;
      provisionSvc = rauthyGeneratedEval.config.systemd.services.rauthy-provision;
      bootstrapSettings = builtins.toJSON rauthyGeneratedEval.config.services.rauthy.settings.bootstrap;
      bootstrapDir = rauthyGeneratedEval.config.services.rauthy.settings.bootstrap.bootstrap_dir;
    in
      runCommand "rauthy-generated-api-key-module-eval" {} ''
        test -x ${bootstrapSvc.serviceConfig.ExecStart}
        grep -q -- 'bootstrap get' ${bootstrapSvc.serviceConfig.ExecStart} \
          || { echo "rauthy generated API key: bootstrap extraction command missing" >&2; exit 1; }
        grep -q -- '--config-file /etc/rauthy/config.toml' ${bootstrapSvc.serviceConfig.ExecStart} \
          || { echo "rauthy generated API key: extraction must use --config-file" >&2; exit 1; }
        grep -q -- '--kind api-key' ${bootstrapSvc.serviceConfig.ExecStart} \
          || { echo "rauthy generated API key: extraction must request api-key kind" >&2; exit 1; }
        grep -q -- '--field token' ${bootstrapSvc.serviceConfig.ExecStart} \
          || { echo "rauthy generated API key: extraction must request token field" >&2; exit 1; }
        grep -q -- 'Rauthy generated bootstrap API key was not available' ${bootstrapSvc.serviceConfig.ExecStart} \
          || { echo "rauthy generated API key: extraction must have a bounded retry diagnostic" >&2; exit 1; }
        test ${lib.escapeShellArg bootstrapSvc.serviceConfig.Restart} = on-failure \
          || { echo "rauthy generated API key: extraction unit must restart on failure" >&2; exit 1; }
        test ${lib.escapeShellArg bootstrapSvc.serviceConfig.RestartSec} = 10s \
          || { echo "rauthy generated API key: extraction unit restart delay must be 10s" >&2; exit 1; }
        test ${lib.escapeShellArg (toString bootstrapSvc.unitConfig.StartLimitBurst)} = 6 \
          || { echo "rauthy generated API key: extraction unit start limit burst must be set" >&2; exit 1; }
        grep -q -- '--key-manager-api-key-file /run/rauthy-provision/api-key' ${provisionSvc.serviceConfig.ExecStart} \
          || { echo "rauthy generated API key: transient mode must use generated key as manager key" >&2; exit 1; }
        grep -q -- '--transient-api-key' ${provisionSvc.serviceConfig.ExecStart} \
          || { echo "rauthy generated API key: transient flag missing from provisioner script" >&2; exit 1; }
        settings=${lib.escapeShellArg bootstrapSettings}
        printf '%s' "$settings" | grep -q 'bootstrap.secrets.enc' \
          || { echo "rauthy generated API key: generated_secrets_file missing from Rauthy bootstrap settings" >&2; exit 1; }
        grep -q 'AuthProviders' ${bootstrapDir}/api_keys.json \
          || { echo "rauthy generated API key: AuthProviders access group missing" >&2; exit 1; }
        grep -q 'ApiKeys' ${bootstrapDir}/api_keys.json \
          || { echo "rauthy generated API key: manager key must include ApiKeys access for transient mode" >&2; exit 1; }
        touch $out
      '';

    vikunja-module-eval = let
      oidcSvc = vikunjaEval.config.systemd.services.vikunja-oidc-env;
      vikunjaSvc = vikunjaEval.config.systemd.services.vikunja;
      configYaml = vikunjaEval.config.environment.etc."vikunja/config.yaml".source;
      failed = c: lib.filter (m: lib.hasPrefix "services.vikunja.mailer" m) (map (a: a.message) (lib.filter (a: !a.assertion) c.assertions));
      ext = m: vikunjaEval.extendModules {modules = [m];};
      storePassword = ext {services.vikunja.mailer.passwordFile = lib.mkForce "/nix/store/x-smtp-pw";};
      missingPassword = ext {services.vikunja.mailer.passwordFile = lib.mkForce null;};
      badUsername = ext {services.vikunja.mailer.username = lib.mkForce "bad\nuser";};
    in
      assert failed vikunjaEval.config == [];
      assert failed storePassword.config != [];
      assert failed missingPassword.config != [];
      assert failed badUsername.config != [];
      assert !(vikunjaEval.config.systemd.services ? vikunja-mailer-env);
      assert !(builtins.elem "/run/vikunja-mailer/env" vikunjaSvc.serviceConfig.EnvironmentFile);
      assert vikunjaSvc.environment.VIKUNJA_MAILER_PASSWORD_FILE == "%d/mailer-password";
      assert vikunjaSvc.serviceConfig.LoadCredential == ["mailer-password:/run/agenix/vikunja-smtp-password"];
      assert missingPassword.config.systemd.services.vikunja.serviceConfig.LoadCredential == [];
      assert builtins.length vikunjaSvc.serviceConfig.ExecStartPre == 1;
        runCommand "vikunja-module-eval" {} ''
          test -n ${lib.escapeShellArg (builtins.toJSON oidcSvc.serviceConfig)}
          grep -Fq 'username: noreply@example.com' ${configYaml}
          if grep -Fq 'CREDENTIALS_DIRECTORY' ${configYaml}; then
            echo "vikunja: service-only CREDENTIALS_DIRECTORY leaked into shared config.yaml" >&2
            exit 1
          fi
          if grep -Fq '/run/agenix/vikunja-smtp-password' ${configYaml}; then
            echo "vikunja: raw runtime password path leaked into config.yaml" >&2
            exit 1
          fi
          pre=${builtins.head vikunjaSvc.serviceConfig.ExecStartPre}
          mkdir -p "$TMPDIR/creds"
          printf 'smtp-secret-value\n' > "$TMPDIR/creds/mailer-password"
          CREDENTIALS_DIRECTORY="$TMPDIR/creds" "$pre"
          printf 'smtp-secret-value' > "$TMPDIR/creds/mailer-password"
          CREDENTIALS_DIRECTORY="$TMPDIR/creds" "$pre"
          printf 'smtp-secret-value\r\n' > "$TMPDIR/creds/mailer-password"
          if CREDENTIALS_DIRECTORY="$TMPDIR/creds" "$pre" 2>"$TMPDIR/crlf.err"; then
            echo "vikunja: CRLF mailer password unexpectedly succeeded" >&2
            exit 1
          fi
          grep -Fq 'LF-only' "$TMPDIR/crlf.err"
          printf 'smtp-secret-value\r' > "$TMPDIR/creds/mailer-password"
          if CREDENTIALS_DIRECTORY="$TMPDIR/creds" "$pre"; then
            echo "vikunja: CR mailer password unexpectedly succeeded" >&2
            exit 1
          fi
          printf '\n' > "$TMPDIR/creds/mailer-password"
          if CREDENTIALS_DIRECTORY="$TMPDIR/creds" "$pre"; then
            echo "vikunja: newline-only mailer password unexpectedly succeeded" >&2
            exit 1
          fi
          : > "$TMPDIR/creds/mailer-password"
          if CREDENTIALS_DIRECTORY="$TMPDIR/creds" "$pre"; then
            echo "vikunja: empty mailer password unexpectedly succeeded" >&2
            exit 1
          fi
          rm -f "$TMPDIR/creds/mailer-password"
          if CREDENTIALS_DIRECTORY="$TMPDIR/creds" "$pre"; then
            echo "vikunja: missing mailer password unexpectedly succeeded" >&2
            exit 1
          fi
          touch $out
        '';

    ntfy-module-eval = let
      cfg = ntfyEval.config;
      failed = c: lib.filter (m: lib.hasPrefix "services.ntfy-sh.provision" m) (map (a: a.message) (lib.filter (a: !a.assertion) c.assertions));
      ext = m: ntfyEval.extendModules {modules = [m];};
      pwPath = v: {services.ntfy-sh.provision.users.can.passwordFile = lib.mkForce v;};
      ntfyStoreEval = ext (pwPath "/nix/store/x-secret");
      ntfyNameEval = ext {
        services.ntfy-sh.provision.users."a,b" = {
          role = "user";
          passwordFile = "/run/x";
        };
      };
      ntfyEmptyAuthEval = ext {services.ntfy-sh.settings.auth-file = lib.mkForce "";};
      ntfyOpenEval = ext {services.ntfy-sh.settings.auth-default-access = lib.mkForce "read-write";};
      ntfyNullEval = builtins.tryEval (builtins.deepSeq (ext (pwPath null)).config.services.ntfy-sh.provision.users.can.passwordFile null);
      ntfyPathEval = builtins.tryEval (builtins.deepSeq (ext (pwPath ./ntfy-eval-secret)).config.services.ntfy-sh.provision.users.can.passwordFile null);
      ntfyAgeGenEval = ext ({lib, ...}: {
        options.age.generators = lib.mkOption {
          type = lib.types.attrsOf lib.types.anything;
          default = {};
        };
      });
      svc = cfg.systemd.services.ntfy-sh-credentials;
      json = builtins.toJSON;
      inherit (svc) script;
    in
      assert ntfyAgeGenEval.config.age.generators ? ntfy-token;
        runCommand "ntfy-module-eval" {} ''
          # generated env file comes last so its credentials win
          test ${lib.escapeShellArg (json cfg.systemd.services.ntfy-sh.serviceConfig.EnvironmentFile)} = '["/run/agenix/ntfy-extra","/run/ntfy-sh-provision/env"]'
          test ${lib.escapeShellArg cfg.services.ntfy-sh.settings.auth-default-access} = deny-all
          test ${lib.escapeShellArg (json (failed cfg))} = '[]'
          # store-backed or relative secret files and open anonymous access are rejected
          test ${lib.escapeShellArg (json (failed ntfyStoreEval.config))} != '[]'
          test ${lib.escapeShellArg (json (failed ntfyNameEval.config))} != '[]'
          test ${lib.escapeShellArg (json (failed ntfyEmptyAuthEval.config))} != '[]'
          test ${lib.escapeShellArg (json (failed ntfyOpenEval.config))} != '[]'
          # null and Nix path values fail the option type
          test ${lib.escapeShellArg (json ntfyNullEval.success)} = false
          test ${lib.escapeShellArg (json ntfyPathEval.success)} = false
          printf '%s\n' ${lib.escapeShellArg (json cfg.services.ntfy-sh.settings.auth-access)} | grep -q 'syndb-publisher:syndb-alerts:wo'
          printf '%s\n' ${lib.escapeShellArg (json svc.serviceConfig.LoadCredential)} | grep -q '/run/agenix/ntfy-can'
          printf '%s\n' ${lib.escapeShellArg (json svc.before)} | grep -q 'ntfy-sh.service'
          # plaintext never in the store: the script only references runtime credential paths
          grep -q '/run/credentials/ntfy-sh-credentials.service/' ${pkgs.writeText "ntfy-script" script}
          ! grep -q '/run/agenix' ${pkgs.writeText "ntfy-script" script}
          touch $out
        '';

    ntfy-env-builder = let
      hostile = "a$(touch /build/x)`touch /build/x`'\"";
      hostileScript = pkgs.writeShellScript "ntfy-env-hostile" (self.lib.ntfy.mkEnvScript {
        ntfy = pkgs.ntfy-sh;
        out = "/build/env";
        users = [
          {
            name = "can";
            role = "admin";
            file = "/build/pw";
          }
        ];
        tokens = [
          {
            user = "can";
            file = "/build/tk";
            label = hostile;
          }
        ];
      });
      script = pkgs.writeShellScript "ntfy-env" (self.lib.ntfy.mkEnvScript {
        ntfy = pkgs.ntfy-sh;
        out = "/build/env";
        users = [
          {
            name = "can";
            role = "admin";
            file = "/build/pw";
          }
        ];
        tokens = [
          {
            user = "can";
            file = "/build/tk";
            label = "ci";
          }
        ];
      });
    in
      runCommand "ntfy-env-builder" {nativeBuildInputs = [pkgs.coreutils pkgs.gnugrep];} ''
        printf 'dummy-password\n' > /build/pw
        printf 'tk_abcdefghijklmnopqrstuvwxyz012\n' > /build/tk
        ${script}
        grep -Eq '^NTFY_AUTH_USERS=can:\$2[aby]\$[^:]+:admin$' /build/env
        grep -Fxq 'NTFY_AUTH_TOKENS=can:tk_abcdefghijklmnopqrstuvwxyz012:ci' /build/env
        grep -Fxq 'NTFY_AUTH_DEFAULT_ACCESS=deny-all' /build/env
        ! grep -q dummy-password /build/env
        printf 'tk_short' > /build/tk
        ! ${script}
        printf 'tk_abcdefghijklmnopqrstuvwxyz012\n' > /build/tk
        # empty (or newline-only) password and empty token are rejected
        printf '\n' > /build/pw
        ! ${script}
        printf 'dummy-password\n' > /build/pw
        : > /build/tk
        ! ${script}
        # hostile label is data, never executed
        printf 'tk_abcdefghijklmnopqrstuvwxyz012\n' > /build/tk
        cd /build
        ${hostileScript}
        test ! -e /build/x
        grep -Fxq ${lib.escapeShellArg "NTFY_AUTH_TOKENS=can:tk_abcdefghijklmnopqrstuvwxyz012:${hostile}"} /build/env
        touch $out
      '';

    vikunja-provision-module-eval = let
      svc = vikunjaProvisionEval.config.systemd.services.vikunja-provision;
      serviceConfig = builtins.toJSON svc.serviceConfig;
      defaultWebhookEvents = builtins.toJSON vikunjaProvisionEval.config.services.vikunja.provision.webhooks."10".events;
    in
      runCommand "vikunja-provision-module-eval" {} ''
        test -n ${lib.escapeShellArg serviceConfig}
        test ${lib.escapeShellArg svc.serviceConfig.Type} = oneshot
        test ${lib.escapeShellArg (toString svc.serviceConfig.RemainAfterExit)} = 1
        printf '%s\n' ${lib.escapeShellArg (builtins.toJSON svc.serviceConfig.LoadCredential)} | grep -q 'vikunja-token:/run/secrets/vikunja-provision-token'
        printf '%s\n' ${lib.escapeShellArg (builtins.toJSON svc.serviceConfig.LoadCredential)} | grep -q 'vikunja-webhook-secret:/run/secrets/vikunja-webhook-secret'
        printf '%s\n' ${lib.escapeShellArg (builtins.toJSON svc.after)} | grep -q 'vikunja.service'
        test -x ${svc.serviceConfig.ExecStart}
        grep -q -- '--webhook-secret-file "$CREDENTIALS_DIRECTORY/vikunja-webhook-secret"' ${svc.serviceConfig.ExecStart}
        test ${lib.escapeShellArg defaultWebhookEvents} = ${lib.escapeShellArg (builtins.toJSON self.lib.vikunja.webhookEvents.taskLifecycle)}
        printf '%s\n' ${lib.escapeShellArg defaultWebhookEvents} | grep -q 'task.assignee.created'
        ! printf '%s\n' ${lib.escapeShellArg defaultWebhookEvents} | grep -q 'task.assigned'
        touch $out
      '';

    forgejo-module-eval = let
      svc = forgejoEval.config.systemd.services.forgejo-seed-oidc;
      serviceConfig = builtins.toJSON svc.serviceConfig;
    in
      runCommand "forgejo-module-eval" {} ''
        test -n ${lib.escapeShellArg serviceConfig}
        test -x ${svc.serviceConfig.ExecStart}
        seed_script=$(grep -m1 'forgejo-seed-oidc$' ${svc.serviceConfig.ExecStart})
        test -x "$seed_script"
        grep -q -- '--config' "$seed_script"
        grep -q -- '/custom/conf/app.ini' "$seed_script"
        grep -q -- '--admin-password-file "$CREDENTIALS_DIRECTORY/admin-password"' ${svc.serviceConfig.ExecStart}
        printf '%s\n' ${lib.escapeShellArg (builtins.toJSON svc.serviceConfig.LoadCredential)} | grep -q 'admin-password:/run/secrets/forgejo-admin-password'
        state_file=$(grep -o '/nix/store/[^ ]*forgejo-provision-state.json' ${svc.serviceConfig.ExecStart})
        grep -q 'sshKeys' "$state_file"
        printf '%s\n' ${lib.escapeShellArg (builtins.toJSON svc.restartTriggers)} | grep -q 'forgejo-provision-state.json'
        touch $out
      '';

    forgejo-generated-secret-module-eval = let
      svc = forgejoGeneratedEval.config.systemd.services.forgejo-seed-oidc;
      serviceConfig = builtins.toJSON svc.serviceConfig;
      execStart = svc.serviceConfig.ExecStart;
    in
      runCommand "forgejo-generated-secret-module-eval" {} ''
        test -n ${lib.escapeShellArg serviceConfig}
        test -x ${execStart}
        grep -q -- 'forgejo-oidc-secret' ${execStart}
        grep -q -- '--state-file /var/lib/forgejo-oidc-secret/oidc-secret' ${execStart}
        printf '%s\n' ${lib.escapeShellArg serviceConfig} | grep -q 'idm-admin:/run/secrets/kanidm-idm-admin'
        printf '%s\n' ${lib.escapeShellArg serviceConfig} | grep -q 'StateDirectory.*forgejo-oidc-secret'
        touch $out
      '';

    stalwart-module-eval = let
      directory = builtins.toJSON stalwartEval.config.services.stalwart.kanidmLdap.registryObject;
    in
      runCommand "stalwart-module-eval" {} ''
        directory=${lib.escapeShellArg directory}
        test -n "$directory"
        printf '%s' "$directory" | grep -Fq '"@type":"Ldap"' || { echo "stalwart: missing @type=Ldap (0.16 Directory discriminator is PascalCase; lowercase is rejected by stalwart-cli apply)" >&2; exit 1; }
        printf '%s' "$directory" | grep -Fq '"bindAuthentication":true' || { echo "stalwart: missing bindAuthentication=true" >&2; exit 1; }
        printf '%s' "$directory" | grep -Fq '"filterLogin":' || { echo "stalwart: missing filterLogin" >&2; exit 1; }
        printf '%s' "$directory" | grep -Fq '"filterMailbox":' || { echo "stalwart: missing filterMailbox" >&2; exit 1; }
        printf '%s' "$directory" | grep -Fq '"bindDn":"dn=token"' || { echo "stalwart: missing bindDn=dn=token" >&2; exit 1; }
        printf '%s' "$directory" | grep -Fq '"baseDn":"dc=auth,dc=example,dc=com"' || { echo "stalwart: missing baseDn" >&2; exit 1; }
        printf '%s' "$directory" | grep -Fq '"bindSecret":' || { echo "stalwart: missing bindSecret" >&2; exit 1; }
        printf '%s' "$directory" | grep -Fq '"filePath":"/run/credentials/stalwart.service/kanidm_bind"' || { echo "stalwart: missing bindSecret.filePath" >&2; exit 1; }
        printf '%s' "$directory" | grep -Fq '"@type":"File"' || { echo "stalwart: missing bindSecret @type=File (0.16 SecretKey variant is PascalCase)" >&2; exit 1; }
        printf '%s' "$directory" | grep -Fq '"attrEmail":{"mail":true}' || { echo "stalwart: attrEmail must be a 0.16 SET object {value:true}, not an array (Map<T> rejects arrays)" >&2; exit 1; }
        printf '%s' "$directory" | grep -Fq '"description":' || { echo "stalwart: missing LdapDirectory description (required-non-empty in 0.16)" >&2; exit 1; }
        if printf '%s' "$directory" | grep -Fq '"bind":{'; then echo "stalwart: found legacy bind object" >&2; exit 1; fi
        if printf '%s' "$directory" | grep -Fq '"filter":{'; then echo "stalwart: found legacy filter object" >&2; exit 1; fi
        if printf '%s' "$directory" | grep -Fq '"attributes":'; then echo "stalwart: found legacy attributes map" >&2; exit 1; fi
        if printf '%s' "$directory" | grep -Fq '"base-dn"'; then echo "stalwart: found legacy base-dn key" >&2; exit 1; fi
        if printf '%s' "$directory" | grep -Fq '"allow-invalid-certs"'; then echo "stalwart: found legacy allow-invalid-certs key" >&2; exit 1; fi
        touch $out
      '';

    stalwart016-module-eval = let
      cfg = stalwart016Eval.config.services.stalwart016;
      clients = builtins.toJSON cfg.oidc.clients;
      plan = stalwart016Eval.config.environment.etc."stalwart016/apply.ndjson".source;
      serviceEnvironment = builtins.toJSON stalwart016Eval.config.systemd.services.stalwart.environment;
    in
      runCommand "stalwart016-module-eval" {} ''
        printf '%s' ${lib.escapeShellArg clients} | grep -Fq '"neverlight-mail"'
        printf '%s' ${lib.escapeShellArg clients} | grep -Fq '"redirectUris":["http://127.0.0.1:49152/callback"]'
        grep -Fq '"@type":"upsert","matchOn":["name"],"object":"NetworkListener"' ${plan}
        printf '%s' ${lib.escapeShellArg serviceEnvironment} | grep -Fq 'STALWART_PUBLIC_URL'
        test ${lib.escapeShellArg cfg.publicUrl} = 'https://mail.example.test'
        touch $out
      '';

    stalwart-oauth-bootstrap-module-eval = let
      service = stalwartOauthBootstrapEval.config.systemd.user.services.nix-provenance-stalwart-oauth-bootstrap-can;
      path = stalwartOauthBootstrapEval.config.systemd.user.paths.nix-provenance-stalwart-oauth-bootstrap-can;
      serviceConfig = builtins.toJSON service.Service;
    in
      runCommand "stalwart-oauth-bootstrap-module-eval" {} ''
        test ${lib.escapeShellArg service.Service.Type} = oneshot
        test ${lib.escapeShellArg service.Service.Restart} = on-failure
        test ${lib.escapeShellArg (toString service.Service.RestartPreventExitStatus)} = 2
        test ${lib.escapeShellArg path.Path.PathChanged} = %t/agenix/stalwart_account_can
        test ${lib.escapeShellArg (builtins.toJSON (path.Unit.Wants or []))} = '[]'
        printf '%s' ${lib.escapeShellArg serviceConfig} | grep -Fq -- 'mail.example.test'
        printf '%s' ${lib.escapeShellArg serviceConfig} | grep -Fq -- ${lib.escapeShellArg stalwartOauthBootstrapPasswordFile}
        if printf '%s' ${lib.escapeShellArg serviceConfig} | grep -Fq -- 'account-secret'; then
          echo "stalwart OAuth bootstrap: secret value leaked into service config" >&2
          exit 1
        fi
        touch $out
      '';

    github-module-eval = let
      inherit (githubEval.config) assertions;
      bot = githubEval.config.systemd.user.services.nix-provenance-github-bot;
      timer = githubEval.config.systemd.user.timers.nix-provenance-github-bot;
      path = githubEval.config.systemd.user.paths.nix-provenance-github-bot;
    in
      assert lib.all (entry: entry.assertion) assertions;
      assert builtins.elem "nix-provenance-github-owner.service" bot.Unit.After;
      assert builtins.elem "agenix.service" bot.Unit.Wants;
      assert lib.hasInfix "--token-file %t/agenix/bot_github_token" bot.Service.ExecStart;
      assert bot.Service.RestartPreventExitStatus == 2;
      assert path.Path.PathChanged == "%t/agenix/bot_github_token";
      assert timer.Timer.OnCalendar == "daily";
        runCommand "github-module-eval" {} ''
          state=$(printf '%s' ${lib.escapeShellArg bot.Service.ExecStart} | grep -o '/nix/store/[^ ]*github-provision-bot.json')
          ${pkgs.jq}/bin/jq -e '.login == "bot" and .acceptInvitationsFrom == ["owner"] and .sshKeys.atlas.key == "ssh-ed25519 AAAA"' "$state"
          if grep -Fq 'owner-token' "$state"; then
            echo "github module: token path leaked into state" >&2
            exit 1
          fi
          touch $out
        '';

    stalwart016-proxy-eval = import ./modules/test/stalwart016-proxy-eval.nix {inherit pkgs self;};
    stalwart016-peer-eval = import ./modules/test/stalwart016-peer-eval.nix {inherit pkgs self;};
    stalwart016-oidc-eval = import ./modules/test/stalwart016-oidc-eval.nix {inherit pkgs nixpkgs self;};

    # Only email-provisioned users reach the CLI state, in the snake_case
    # subset identity-cli reads.
    identity-cli-module-eval = let
      env = identityCliEval.config.environment.variables;
    in
      runCommand "identity-cli-module-eval" {nativeBuildInputs = [pkgs.jq];} ''
        test ${lib.escapeShellArg env.RAUTHY_URL} = https://id.example.org
        jq -e '.users == {"guest@example.org": {
          send_password_email: true,
          password_email_redirect_uri: "https://app.example.org/login",
          given_name: "Guest"
        }}' ${env.RAUTHY_PROVISION_STATE} > /dev/null
        touch $out
      '';

    # The kanidm-credentials reconcile module must evaluate to a concrete oneshot,
    # and its reconcile script must pass shellcheck (forced by depending on the
    # built ExecStart below).
    kanidm-credentials-module-eval = let
      svc = kanidmCredentialsEval.config.systemd.services.kanidm-credentials;
      serviceConfig = builtins.toJSON svc.serviceConfig;
      ldapOnlyEval = kanidmCredentialsEval.extendModules {
        modules = [
          {
            services.kanidm-credentials = {
              ldapUnixBind = lib.mkForce false;
              posixAccounts = lib.mkForce {};
              serviceAccount = lib.mkForce null;
            };
          }
        ];
      };
      ldapOnlySvc = ldapOnlyEval.config.systemd.services.kanidm-credentials;
      noopEval = kanidmCredentialsEval.extendModules {
        modules = [
          {
            services.kanidm-credentials = {
              ldapUnixBind = lib.mkForce null;
              posixAccounts = lib.mkForce {};
              serviceAccount = lib.mkForce null;
            };
          }
        ];
      };
      noopSvc = noopEval.config.systemd.services.kanidm-credentials;
    in
      runCommand "kanidm-credentials-module-eval" {} ''
        test -n ${lib.escapeShellArg serviceConfig}
        test -x ${svc.serviceConfig.ExecStart}
        # Read the script directly: grep -q may close a printf pipe early,
        # making a successful assertion fail with SIGPIPE under pipefail.
        script=${svc.serviceConfig.ExecStart}
        grep -q 'set-ldap-unix-bind true' "$script"
        grep -q 'set-initial-primary-password can --primary-from' "$script"
        grep -q 'ssh-public-key ensure can hm-identity' "$script"
        grep -q 'set-posix-password noreply' "$script"
        # gidNumber posix-enables the person before its password is set.
        grep -q 'posix-extend noreply --gid-number 1010 --login-shell /bin/sh' "$script"
        test "$(grep -n 'posix-extend noreply' "$script" | cut -d: -f1)" -lt "$(grep -n 'set-posix-password noreply' "$script" | cut -d: -f1)"
        ! grep -q 'posix-extend can' "$script"
        printf '%s' ${lib.escapeShellArg serviceConfig} | grep -q '/run/agenix/primary-can' \
          || { echo "kanidm-credentials: initial primary password LoadCredential missing" >&2; exit 1; }
        grep -q 'service-account create stalwart-ldap' "$script"
        grep -q 'group-add-members idm_people_pii_read stalwart-ldap' "$script"
        grep -q '/var/lib/kanidm-credentials/stalwart-ldap.token' "$script"

        # ldapUnixBind-only (no serviceAccount, no posixAccounts) must pass shellcheck without SC2329.
        ldap_only_script=${ldapOnlySvc.serviceConfig.ExecStart}
        test -x "$ldap_only_script"
        grep -q 'set-ldap-unix-bind false' "$ldap_only_script"
        ! grep -q '^idm()' "$ldap_only_script"

        # No-op reconcile (all optional blocks empty) must also pass shellcheck without unused vars/funcs.
        noop_script=${noopSvc.serviceConfig.ExecStart}
        test -x "$noop_script"
        ! grep -q '^idm()' "$noop_script"
        ! grep -q '^cred=' "$noop_script"
        touch $out
      '';

    windmill-module-eval = let
      server = windmillEval.config.systemd.services.windmill-server;
      svc = windmillEval.config.systemd.services.windmill-provision;
      lock = windmillEval.config.systemd.services.windmill-lock-default-admin;
      rotate = windmillEval.config.systemd.services.windmill-rotate-pass;
      json = builtins.toJSON;
      failed = c: lib.filter (m: lib.hasPrefix "services.windmill.provision" m) (map (a: a.message) (lib.filter (a: !a.assertion) c.assertions));
      ext = m: windmillEval.extendModules {modules = [m];};
      storeSecret = ext {services.windmill.provision.superadminSecretFile = lib.mkForce "/nix/store/x-secret";};
      lockout = ext {services.windmill.provision.users.can.admin = lib.mkForce false;};
      ghostToken = ext {services.windmill.provision.tokens.t.user = "ghost";};
      stockAdmin = ext {services.windmill.provision.users.can.email = lib.mkForce "Admin@Windmill.dev";};
      memberless = ext {
        services.windmill.provision = {
          workspaces.other.name = "Other";
          users.ops = {
            email = "ops@example.test";
            passwordFile = "/run/agenix/ops";
            admin = false;
          };
          tokens.t = {
            user = "ops";
            workspace = "other";
          };
        };
      };
      upperEmail = ext {services.windmill.provision.users.can.email = lib.mkForce "Can@example.test";};
      plainHttpUrl = ext {services.windmill.provision.url = "http://windmill.example.test";};
      storeVariable = ext {
        services.windmill.provision.workspaces.studio.variables."f/fleetix_hub/hub_token".valueFile = lib.mkForce "/nix/store/x-token";
      };
      badScriptPath = ext {
        services.windmill.provision.workspaces.studio.scripts = lib.mkForce {
          "f/fleetix hub/gen" = {
            language = "bun";
            contentFile = "/nix/store/x.ts";
          };
        };
      };
      badVariablePath = ext {
        services.windmill.provision.workspaces.studio.variables = lib.mkForce {
          "not-a-windmill-path" = {valueFile = "/run/agenix/x";};
        };
      };
      threeWorkspaces = ext {
        services.windmill.provision.workspaces = {
          a.name = "A";
          b.name = "B";
          c.name = "C";
        };
      };
      noScripts = ext {
        services.windmill.provision.workspaces.studio.scripts = lib.mkForce {};
      };
    in
      runCommand "windmill-module-eval" {} ''
        test ${lib.escapeShellArg (json (failed windmillEval.config))} = '[]'
        test ${lib.escapeShellArg (json (failed storeSecret.config))} != '[]'
        test ${lib.escapeShellArg (json (failed lockout.config))} != '[]'
        test ${lib.escapeShellArg (json (failed ghostToken.config))} != '[]'
        test ${lib.escapeShellArg (json (failed stockAdmin.config))} != '[]'
        test ${lib.escapeShellArg (json (failed threeWorkspaces.config))} != '[]'
        test ${lib.escapeShellArg (json (failed plainHttpUrl.config))} != '[]'
        test ${lib.escapeShellArg (json (failed upperEmail.config))} != '[]'
        test ${lib.escapeShellArg (json (failed memberless.config))} != '[]'
        test ${lib.escapeShellArg (json (failed storeVariable.config))} != '[]'
        test ${lib.escapeShellArg (json (failed badScriptPath.config))} != '[]'
        test ${lib.escapeShellArg (json (failed badVariablePath.config))} != '[]'
        # The dispatcher directory is reserved, through aliases and `..` too.
        ${lib.concatMapStrings (p: "test ${lib.escapeShellArg (json (failed (ext {services.windmill.provision.users.can.passwordFile = lib.mkForce p;}).config))} != '[]'\n") ["/run/windmill-rotate/dispatch/can" "/run/windmill-rotate/dispatch/pending" "/var/run/windmill-rotate/dispatch/can" "/run//windmill-rotate/./dispatch/can" "/run/agenix/../windmill-rotate/dispatch/can"]}
        test ${lib.escapeShellArg (json (failed
          (ext {
            services.windmill.provision.tokens.t = {
              user = "can";
              path = "/run/windmill-rotate/dispatch/pending";
            };
          }).config))} != '[]'
        test ${lib.escapeShellArg (json (failed (ext {services.windmill.provision.users.can.passwordFile = lib.mkForce "/run/windmill-rotate/can";}).config))} = '[]'
        # Rotation watch covers the secret and its parent dir (agenix symlink swap).
        printf '%s' ${lib.escapeShellArg (json windmillEval.config.systemd.paths.windmill-rotate.pathConfig.PathChanged)} | grep -q '"/run/agenix"'
        test ${lib.escapeShellArg svc.serviceConfig.Type} = oneshot
        printf '%s' ${lib.escapeShellArg (json svc.after)} | grep -q windmill-server.service
        # Locking the stock admin must not wait on (or load) any secret file.
        test ${lib.escapeShellArg (json (lock.serviceConfig.LoadCredential or []))} = '[]'
        printf '%s' ${lib.escapeShellArg (json svc.requires)} | grep -q windmill-lock-default-admin.service
        printf '%s' ${lib.escapeShellArg (json svc.after)} | grep -q windmill-lock-default-admin.service
        # Deploys are serial, so the start timeout is the per-script budget times
        # the declared script count (2 in the fixture) plus startup headroom.
        printf '%s' ${lib.escapeShellArg (json svc.serviceConfig.TimeoutStartSec)} | grep -q '^"1200s"$'
        printf '%s' ${lib.escapeShellArg svc.serviceConfig.ExecStart} | grep -q -- '--deploy-timeout 300'
        # Nothing to deploy means nothing to wait for, and an older provisioner
        # has no `--deploy-timeout` flag to accept.
        ! printf '%s' ${lib.escapeShellArg noScripts.config.systemd.services.windmill-provision.serviceConfig.ExecStart} | grep -q -- '--deploy-timeout'
        # The rotation check reads the secret as a credential, not from its path.
        printf '%s' ${lib.escapeShellArg (json rotate.serviceConfig.LoadCredential)} | grep -q 'superadmin:/run/agenix/windmill-superadmin'
        grep -q -- '--secret-file "$CREDENTIALS_DIRECTORY/superadmin"' ${rotate.serviceConfig.ExecStart}
        printf '%s' ${lib.escapeShellArg (json server.serviceConfig.LoadCredential)} | grep -q 'superadmin:/run/agenix/windmill-superadmin'
        printf '%s' ${lib.escapeShellArg (json server.serviceConfig.ExecStartPre)} | grep -q ' env '
        printf '%s' ${lib.escapeShellArg (json server.serviceConfig.EnvironmentFile)} | grep -q '/run/windmill-provision/env'
        # Secret values and plain Environment= never carry the superadmin secret.
        ! printf '%s' ${lib.escapeShellArg (json server.environment)} | grep -q SUPERADMIN
        state_file=$(printf '%s' ${lib.escapeShellArg svc.serviceConfig.ExecStart} | grep -o '/nix/store/[^ ]*windmill-provision-state.json')
        grep -q '"disable_default_admin":true' "$state_file"
        grep -q '"email":"can@example.test"' "$state_file"
        grep -q '"mode":"0640"' "$state_file"
        # Scripts ship their code path, not their content; the variable ships a
        # credential id and never its runtime file or value.
        grep -q '"f/fleetix_hub/comfy_generate":{"content_file":"/nix/store/fixture-comfy_generate.ts","language":"bun","summary":"Submit ComfyUI prompts"}' "$state_file"
        grep -q '"f/fleetix_hub/hub_token":{"credential_name":"password-windmill-variable-[^"]*","description":"Fleetix Hub receipt bearer","is_secret":true}' "$state_file"
        # A path literal keeps its store context: the file is realized and in the
        # state file's closure. A `toString` leaves the string without context, so
        # the path is never copied to the store and this read fails.
        literal=$(sed -n 's/.*"f\/fleetix_hub\/literal":{"content_file":"\([^"]*\)".*/\1/p' "$state_file")
        case "$literal" in /nix/store/*) ;; *) echo "literal content file missing: $literal"; exit 1;; esac
        grep -q LITERAL_FIXTURE_MARKER "$literal"
        grep -q '"f/fleetix_hub/literal":{"content_file":"[^"]*","language":"bun","summary":"Literal path fixture","tag":"hub"}' "$state_file"
        # Empty script and variable maps are omitted, so a host pinning an older
        # provisioner (strict state parsing) still starts.
        ! grep -q '"other":{"name":"Other","scripts"' "$state_file"
        ! grep -q '"other":{"name":"Other","variables"' "$state_file"
        grep -q '"other":{"name":"Other"}' "$state_file"
        ! grep -q '/run/agenix' "$state_file"
        # The value file is a systemd credential, watched for in-place rotation.
        printf '%s' ${lib.escapeShellArg (json svc.serviceConfig.LoadCredential)} | grep -q ':/run/agenix/windmill-hub-token'
        printf '%s' ${lib.escapeShellArg (json windmillEval.config.systemd.paths.windmill-rotate.pathConfig.PathChanged)} | grep -q '"/run/agenix/windmill-hub-token"'
        # One watcher for every input: separate ones restart the oneshot over each other.
        test ${lib.escapeShellArg (json (lib.filter (n: lib.hasPrefix "windmill-" n && lib.hasSuffix "rotate" n) (lib.attrNames windmillEval.config.systemd.paths)))} = '["windmill-rotate"]'
        printf '%s' ${lib.escapeShellArg (json windmillEval.config.systemd.services.windmill-rotate-pass.after)} | grep -q windmill-provision.service
        # The marker lives one level below every watched directory, even when a
        # credential sits in /run/windmill-rotate (its parent stays watched).
        ${assert (let
          watch = (ext {services.windmill.provision.users.can.passwordFile = lib.mkForce "/run/windmill-rotate/can";}).config.systemd.paths.windmill-rotate.pathConfig.PathChanged;
          marker = windmillEval.config.systemd.paths.windmill-rotate-pending.pathConfig.PathExists;
        in
          lib.elem "/run/windmill-rotate" watch && !(lib.elem (dirOf marker) watch)); ""}
        # The dispatcher loads no credential; a missing file fails only one pass.
        test ${lib.escapeShellArg (json (windmillEval.config.systemd.services.windmill-rotate.serviceConfig.LoadCredential or null))} = null
        ${lib.concatMapStrings (u: "test ${lib.escapeShellArg (toString windmillEval.config.systemd.services.${u}.unitConfig.StartLimitIntervalSec)} = 0\n") ["windmill-rotate-mark" "windmill-rotate" "windmill-rotate-pass" "windmill-provision"]}
        touch $out
      '';

    n8n-module-eval = let
      server = n8nEval.config.systemd.services.n8n;
      owner = n8nEval.config.systemd.services.n8n-owner-env;
      svc = n8nEval.config.systemd.services.n8n-provision;
      rotate = n8nEval.config.systemd.services.n8n-provision-rotate;
      json = builtins.toJSON;
      failed = c: lib.filter (m: lib.hasPrefix "services.n8n.provision" m) (map (a: a.message) (lib.filter (a: !a.assertion) c.assertions));
      storeSecret = n8nEval.extendModules {modules = [{services.n8n.provision.owner.passwordFile = lib.mkForce "/nix/store/x-secret";}];};
      # (foo-bar, va) and (foo, bar-va) must not share a credential id.
      overlap = n8nEval.extendModules {
        modules = [{services.n8n.provision.credentials.studio-webhook.dataFiles.name = "/run/agenix/c";}];
      };
      collide = n8nEval.extendModules {
        modules = [
          {
            services.n8n.provision.credentials = {
              foo-bar = {
                type = "httpHeaderAuth";
                dataFiles.va = "/run/agenix/a";
              };
              foo = {
                type = "httpHeaderAuth";
                dataFiles.bar-va = "/run/agenix/b";
              };
            };
          }
        ];
      };
      collideIds = map (e: lib.head (lib.splitString ":" e)) (lib.filter (e: lib.hasInfix "/run/agenix/a" e || lib.hasInfix "/run/agenix/b" e) collide.config.systemd.services.n8n-provision.serviceConfig.LoadCredential);
      undeclaredWorkflowCredential = n8nEval.extendModules {
        modules = [
          {
            services.n8n.provision.workflows.fleetix-hub-claim.credentials."Fleetix Hub webhook token" = lib.mkForce "ghost";
          }
        ];
      };
      misplacedPrefix = n8nEval.extendModules {
        modules = [
          {
            services.n8n.provision.credentials.studio-webhook.dataFilePrefixes.name = lib.mkForce "Bearer ";
          }
        ];
      };
      noWorkflows = n8nEval.extendModules {
        modules = [{services.n8n.provision.workflows = lib.mkForce {};}];
      };
      deactivateStateFile = builtins.head (builtins.filter (p: lib.hasInfix "n8n-deactivate-state.json" (toString p)) n8nEval.config.systemd.services.n8n-deactivate.restartTriggers);
    in
      runCommand "n8n-module-eval" {} ''
        test ${lib.escapeShellArg (json (failed n8nEval.config))} = '[]'
        test ${lib.escapeShellArg (json (failed storeSecret.config))} != '[]'
        test ${lib.escapeShellArg (json (failed overlap.config))} != '[]'
        test ${lib.escapeShellArg (json (failed undeclaredWorkflowCredential.config))} != '[]'
        test ${lib.escapeShellArg (json (failed misplacedPrefix.config))} != '[]'
        printf '%s' ${lib.escapeShellArg (json n8nEval.config.systemd.paths.n8n-provision-rotate.pathConfig.PathChanged)} | grep -q '"/run/agenix"'
        test ${lib.escapeShellArg (toString (lib.length collideIds))} = 2
        test ${lib.escapeShellArg (toString (lib.length (lib.unique collideIds)))} = 2
        test ${lib.escapeShellArg svc.serviceConfig.Type} = oneshot
        printf '%s' ${lib.escapeShellArg (json svc.after)} | grep -q n8n.service
        # Deactivation is its own unit, ordered before the credential-loading one,
        # and holds only the owner password.
        printf '%s' ${lib.escapeShellArg (json n8nEval.config.systemd.services.n8n-deactivate.serviceConfig.LoadCredential)} | grep -q '^\["owner-password:/run/agenix/n8n-owner"\]$'
        printf '%s' ${lib.escapeShellArg (json n8nEval.config.systemd.services.n8n-deactivate.serviceConfig.ExecStart)} | grep -q ' deactivate '
        # The pre-pass state carries the URL, the owner and the inactive names,
        # and no credential or workflow declaration: a declaration the reconciler
        # rejects must not stop an unpublish.
        grep -q '"inactive_workflows":\[\]' ${lib.escapeShellArg (toString deactivateStateFile)}
        ! grep -q '"credentials"\|"workflows"\|"execution_timeout"' ${lib.escapeShellArg (toString deactivateStateFile)}
        grep -q '"credential_name":"owner-password"' ${lib.escapeShellArg (toString deactivateStateFile)}
        # A transient pre-pass failure is retried without a manual start, but the
        # timer is pulled in by the oneshots and stops with them: enabled on its
        # own it would tick inside a switch's stop→start window and start the
        # units still loaded from the old generation.
        test ${lib.escapeShellArg (json n8nEval.config.systemd.timers.n8n-provision-retry.timerConfig.Unit)} = '"n8n-provision.service"'
        test ${lib.escapeShellArg (json n8nEval.config.systemd.timers.n8n-provision-retry.wantedBy)} = '[]'
        test ${lib.escapeShellArg (toString n8nEval.config.systemd.timers.n8n-provision-retry.unitConfig.StartLimitIntervalSec)} = 0
        printf '%s' ${lib.escapeShellArg (json n8nEval.config.systemd.timers.n8n-provision-retry.partOf)} | grep -q '"n8n.service"'
        printf '%s' ${lib.escapeShellArg (json n8nEval.config.systemd.timers.n8n-provision-retry.partOf)} | grep -q '"n8n-provision.service"'
        printf '%s' ${lib.escapeShellArg (json n8nEval.config.systemd.timers.n8n-provision-retry.partOf)} | grep -q '"n8n-deactivate.service"'
        test ${lib.escapeShellArg (json svc.wants)} = '["n8n-provision-retry.timer"]'
        test ${lib.escapeShellArg (json n8nEval.config.systemd.services.n8n-deactivate.wants)} = '["n8n-provision-retry.timer"]'
        # No workflows declared: no pre-pass, no retry timer, and the reconciler
        # unit does not order after a pre-pass that does not exist. An older
        # provisioner has no `deactivate` subcommand.
        test ${lib.escapeShellArg (json (noWorkflows.config.systemd.services ? n8n-deactivate))} = 'false'
        test ${lib.escapeShellArg (json (noWorkflows.config.systemd.timers ? n8n-provision-retry))} = 'false'
        test ${lib.escapeShellArg (json noWorkflows.config.systemd.services.n8n-provision.requires)} = '["n8n.service"]'
        printf '%s' ${lib.escapeShellArg (json svc.after)} | grep -q n8n-deactivate.service
        printf '%s' ${lib.escapeShellArg (json svc.requires)} | grep -q n8n-deactivate.service
        # A switch's /run/agenix burst must not hit either rotate unit's start limit.
        test ${lib.escapeShellArg (json rotate.unitConfig.StartLimitIntervalSec)} = 0
        test ${lib.escapeShellArg (json n8nEval.config.systemd.services.n8n-provision-credentials-rotate.unitConfig.StartLimitIntervalSec)} = 0
        # The rotation check reads the password as a credential, not from its path.
        printf '%s' ${lib.escapeShellArg (json rotate.serviceConfig.LoadCredential)} | grep -q 'owner-password:/run/agenix/n8n-owner'
        printf '%s' ${lib.escapeShellArg rotate.serviceConfig.ExecCondition} | grep -q -- '--password-file %d/owner-password'
        # The owner password must not be a credential of the n8n unit itself.
        ! printf '%s' ${lib.escapeShellArg (json (server.serviceConfig.LoadCredential or []))} | grep -q 'owner-password'
        printf '%s' ${lib.escapeShellArg (json owner.serviceConfig.LoadCredential)} | grep -q 'owner-password:/run/agenix/n8n-owner'
        printf '%s' ${lib.escapeShellArg owner.serviceConfig.ExecStart} | grep -q 'owner-env'
        printf '%s' ${lib.escapeShellArg (json server.requires)} | grep -q n8n-owner-env.service
        printf '%s' ${lib.escapeShellArg (json server.serviceConfig.EnvironmentFile)} | grep -q '/run/n8n-provision/owner.env'
        printf '%s' ${lib.escapeShellArg (json svc.serviceConfig.LoadCredential)} | grep -q ':/run/agenix/n8n-webhook'
        state_file=$(printf '%s' ${lib.escapeShellArg svc.serviceConfig.ExecStart} | grep -o '/nix/store/[^ ]*n8n-provision-state.json')
        grep -q '"type":"httpHeaderAuth"' "$state_file"
        grep -q '"name":"X-Studio-Token"' "$state_file"
        # n8n's default execution timeout is read from /rest/settings at run time,
        # so it is not mirrored into the state file.
        ! grep -q 'execution_timeout' "$state_file"
        # The workflow ships its JSON path and the reference->credential map; the
        # credential itself stays a provisioned id resolved at run time.
        grep -q '"fleetix-hub-claim":{"active":true,"credentials":{"Fleetix Hub webhook token":"studio-webhook"},"file":"/nix/store/[^"]*-fixture-n8n-workflow.json"}' "$state_file"
        # A path literal keeps its store context: the file is realized and in the
        # state file's closure. A `toString` leaves the string without context, so
        # the path is never copied to the store and this read fails.
        workflow_file=$(sed -n 's/.*"file":"\([^"]*\)".*/\1/p' "$state_file")
        case "$workflow_file" in /nix/store/*) ;; *) echo "workflow file missing: $workflow_file"; exit 1;; esac
        grep -q '"type": "n8n-nodes-base.webhook"' "$workflow_file"
        # Empty maps are omitted, so a host pinning an older provisioner (strict
        # state parsing) still starts, and no prefix key appears without one.
        no_workflows_state=$(printf '%s' ${lib.escapeShellArg (json noWorkflows.config.systemd.services.n8n-provision.serviceConfig.ExecStart)} | grep -o '/nix/store/[^ ]*n8n-provision-state.json')
        test "$state_file" != "$no_workflows_state"
        ! grep -q '"workflows"' "$no_workflows_state"
        ! grep -q 'data_file_prefixes' "$state_file"
        ! grep -q '/run/agenix' "$state_file"
        touch $out
      '';

    postiz-module-eval = let
      svc = postizEval.config.systemd.services.postiz-provision;
      timer = postizEval.config.systemd.timers.postiz-provision;
      json = builtins.toJSON;
      failed = c: lib.filter (m: lib.hasPrefix "services.postiz.provision" m) (map (a: a.message) (lib.filter (a: !a.assertion) c.assertions));
      ext = m: postizEval.extendModules {modules = [m];};
      worldMode = ext {services.postiz.provision.tokens.fleetix-hub.mode = lib.mkForce "0644";};
      storePath = ext {services.postiz.provision.tokens.fleetix-hub.path = lib.mkForce "/nix/store/x-token";};
      plainHttp = ext {services.postiz.provision.url = lib.mkForce "http://postiz.example.test";};
      badUnit = ext {services.postiz.provision.notifyUnits = lib.mkForce ["bad unit"];};
      withOauth = ext {
        services.postiz.provision.oauth = {
          enable = true;
          authUrl = "https://auth.example.test/ui/oauth2";
          tokenUrl = "https://auth.example.test/oauth2/token";
          userInfoUrl = "https://auth.example.test/oauth2/openid/postiz/userinfo";
          clientId = "postiz";
          clientSecretFile = "/run/agenix/postiz-oidc-secret";
        };
      };
      storeOauthSecret = ext {
        services.postiz.provision.oauth = {
          enable = true;
          authUrl = "https://auth.example.test/ui/oauth2";
          tokenUrl = "https://auth.example.test/oauth2/token";
          userInfoUrl = "https://auth.example.test/oauth2/openid/postiz/userinfo";
          clientId = "postiz";
          clientSecretFile = "/nix/store/x-oauth-secret";
        };
      };
    in
      runCommand "postiz-module-eval" {} ''
        test ${lib.escapeShellArg (json (failed postizEval.config))} = '[]'
        test ${lib.escapeShellArg (json (failed worldMode.config))} != '[]'
        test ${lib.escapeShellArg (json (failed storePath.config))} != '[]'
        test ${lib.escapeShellArg (json (failed plainHttp.config))} != '[]'
        test ${lib.escapeShellArg (json (failed badUnit.config))} != '[]'
        test ${lib.escapeShellArg (json (failed withOauth.config))} = '[]'
        test ${lib.escapeShellArg (json (failed storeOauthSecret.config))} != '[]'
        test ${lib.escapeShellArg svc.serviceConfig.Type} = oneshot
        printf '%s' ${lib.escapeShellArg (json svc.after)} | grep -q postiz-backend.service
        printf '%s' ${lib.escapeShellArg (json timer.partOf)} | grep -q postiz-backend.service
        state_file=$(printf '%s' ${lib.escapeShellArg svc.serviceConfig.ExecStart} | grep -o '/nix/store/[^ ]*postiz-provision-state.json')
        grep -q '"allow_pending":true' "$state_file"
        grep -q '"database":"postiz"' "$state_file"
        grep -q '"fleetix-hub":{"group":"fleetix-hub","mode":"0400","owner":"fleetix-hub","path":"/var/lib/postiz-provision/tokens/fleetix-hub"}' "$state_file"
        grep -q '"notify_units":\["fleetix-hub.service"\]' "$state_file"
        # OIDC client secret rides via LoadCredential into tmpfs EnvironmentFile, never Environment=.
        printf '%s' ${lib.escapeShellArg (json withOauth.config.systemd.services.postiz-backend.serviceConfig.LoadCredential)} | grep -q 'oauth-client-secret:/run/agenix/postiz-oidc-secret'
        printf '%s' ${lib.escapeShellArg (json withOauth.config.systemd.services.postiz-backend.serviceConfig.EnvironmentFile)} | grep -q '/run/postiz-provision/oauth.env'
        ! printf '%s' ${lib.escapeShellArg (json withOauth.config.systemd.services.postiz-backend.environment)} | grep -q CLIENT_SECRET
        touch $out
      '';

    tuwunel-module-eval = let
      svc = tuwunelEval.config.systemd.services.tuwunel;
      provisionSvc = tuwunelEval.config.systemd.services.tuwunel-provision;
      serviceConfig = builtins.toJSON svc.serviceConfig;
      settings = builtins.toJSON tuwunelEval.config.services.matrix-tuwunel.settings.global.identity_provider.kanidm;
      provisionConfig = builtins.toJSON provisionSvc.serviceConfig;
      roomIdType = (tuwunelEval.options.services.matrix-tuwunel.provision.rooms.type.getSubOptions []).expectedRoomId.type;
    in
      assert import ./modules/test/tuwunel-room-ids.nix {inherit lib roomIdType;};
        runCommand "tuwunel-module-eval" {} ''
          settings=${lib.escapeShellArg settings}
          service=${lib.escapeShellArg serviceConfig}
          provision=${lib.escapeShellArg provisionConfig}
          printf '%s' "$settings" | grep -q '"client_id":"matrix"' \
            || { echo "tuwunel: OIDC client_id missing" >&2; exit 1; }
          printf '%s' "$settings" | grep -q '"issuer_url":"https://auth.example.com/oauth2/openid/matrix"' \
            || { echo "tuwunel: OIDC issuer_url missing" >&2; exit 1; }
          printf '%s' "$settings" | grep -q '"callback_url":"https://matrix.example.com/_matrix/client/unstable/login/sso/callback/matrix"' \
            || { echo "tuwunel: OIDC callback_url missing" >&2; exit 1; }
          printf '%s' "$settings" | grep -q '"userid_claims":\["preferred_username"\]' \
            || { echo "tuwunel: OIDC userid_claims missing" >&2; exit 1; }
          printf '%s' "$settings" | grep -q '"unique_id_fallbacks":false' \
            || { echo "tuwunel: unique_id_fallbacks false missing" >&2; exit 1; }
          printf '%s' "$settings" | grep -q '/run/credentials/tuwunel.service/password-oidc-kanidm-' \
            || { echo "tuwunel: OIDC client_secret_file must point at runtime credential" >&2; exit 1; }
          printf '%s' "$service" | grep -q '/run/agenix/matrix-oidc-client-secret' \
            || { echo "tuwunel: OIDC LoadCredential source missing" >&2; exit 1; }
          if printf '%s' "$settings" | grep -q '/run/agenix/matrix-oidc-client-secret'; then
            echo "tuwunel: rendered settings must not contain agenix source path" >&2
            exit 1
          fi
          printf '%s' "$provision" | grep -q '/run/agenix/matrix-admin-password' \
            || { echo "tuwunel: matrix-admin password LoadCredential missing" >&2; exit 1; }
          state_file=$(printf '%s' ${lib.escapeShellArg provisionSvc.serviceConfig.ExecStart} | grep -o '/nix/store/[^ ]*tuwunel-provision-state.json')
          grep -q '"admin_token_user":"matrix-admin"' "$state_file" \
            || { echo "tuwunel: admin_token_user missing from provision state" >&2; exit 1; }
          grep -q '"alias":"#canix-alerts:matrix.example.com"' "$state_file" \
            || { echo "tuwunel: Matrix alert room missing from provision state" >&2; exit 1; }
          grep -q '"@matrix-alerts:matrix.example.com"' "$state_file" \
            || { echo "tuwunel: Matrix alert room invite missing from provision state" >&2; exit 1; }
          grep -q '"creator":"iris","encrypted":true' "$state_file" \
            || { echo "tuwunel: encrypted owner-created room policy missing" >&2; exit 1; }
          grep -q '"alias":"#hermes-iris:matrix.example.com"' "$state_file" \
            || { echo "tuwunel: owner-created room alias missing" >&2; exit 1; }
          touch $out
        '';

    # The third-party adapter must derive the pink-raven rauthy users (can keyed by
    # kanidm login, eric/caroline emailed a set-password link) and the kanidm-backend
    # OAuth2 federation client + host-owned group member, all from the uniform user schema.
    adapter-module-eval = let
      svc = adapterEval.config.systemd.services.rauthy-provision;
      serviceConfig = builtins.toJSON svc.serviceConfig;
      renderedStateFile = toString (builtins.head svc.restartTriggers);
      rauthyUsers = builtins.toJSON adapterEval.config.services.rauthy.provision.users;
      kanidmOauth2 = builtins.toJSON adapterEval.config.services.kanidm.provision.systems.oauth2;
      kanidmPersons = builtins.toJSON adapterEval.config.services.kanidm.provision.persons;
    in
      assert !(adapterEval.config.services.kanidm.provision.persons ? dejana);
      # can is provider-backed: Rauthy onboards it on first sign-in, so a
      # timer reloads provisioning to apply its declared state afterwards.
      assert adapterEval.config.systemd.timers.rauthy-provision-onboarding.timerConfig.OnUnitActiveSec == "15min";
      assert lib.hasSuffix "systemctl try-reload-or-restart rauthy-provision.service"
      adapterEval.config.systemd.services.rauthy-provision-onboarding.serviceConfig.ExecStart;
      assert import ./modules/test/adapter-credentials.nix {
        inherit lib;
        adapter = self.lib.adapter;
      };
      assert adapterEval.config.services.kanidm.provision.groups.internal-tool-users.members == ["dejana"];
      assert let
        lazyGateEval = nixpkgs.lib.nixosSystem {
          inherit system;
          specialArgs = {inherit self;};
          modules = [
            self.nixosModules.rauthy
            self.nixosModules.externalApp
            ({config, ...}: {
              system.stateVersion = "25.11";
              services.provenance.externalApps.rauthy-gated = {
                enable = config.services.rauthy.provision.enable;
                backend = "rauthy";
                redirectUris = ["https://app.example.test/cb"];
              };
              services.provenance.externalApps.kanidm-gated = {
                enable = config.services.kanidm.provision.enable;
                backend = "kanidm";
                redirectUris = ["https://app.example.test/cb"];
              };
            })
          ];
        };
      in
        !lazyGateEval.config.services.rauthy.provision.enable
        && !lazyGateEval.config.services.kanidm.provision.enable;
        runCommand "adapter-module-eval" {} ''
          users=${lib.escapeShellArg rauthyUsers}
          rendered_state=$(cat ${lib.escapeShellArg renderedStateFile})
          oauth2=${lib.escapeShellArg kanidmOauth2}
          persons=${lib.escapeShellArg kanidmPersons}
          service=${lib.escapeShellArg serviceConfig}
          for e in can@tartanoglu.com efirley@protonmail.com carolinestahl@gmx.net bot@example.com; do
            printf '%s' "$users" | grep -q "$e" || { echo "adapter: rauthy user $e missing" >&2; exit 1; }
          done
          # eric + caroline get an emailed set-password link; can does not.
          printf '%s' "$users" | grep -q '"sendPasswordEmail":true' \
            || { echo "adapter: no emailed (passwordInitByEmail) rauthy user rendered" >&2; exit 1; }
          printf '%s' "$users" | grep -q '"requiredAuthProvider":"kanidm"' \
            || { echo "adapter: kanidmLogin user missing requiredAuthProvider marker" >&2; exit 1; }
          ! printf '%s' "$users" | grep -oE '"efirley@protonmail.com":\{[^}]*\}' | grep -q 'requiredAuthProvider' \
            || { echo "adapter: passwordInitByEmail user must not carry requiredAuthProvider" >&2; exit 1; }
          printf '%s' "$rendered_state" | grep -q '"required_auth_provider":"kanidm"' \
            || { echo "adapter: requiredAuthProvider did not render into provision state" >&2; exit 1; }
          printf '%s' "$rendered_state" | grep -q '/run/credentials/rauthy-provision.service/password-bot' \
            || { echo "adapter: passwordFromFile did not render runtime password path" >&2; exit 1; }
          printf '%s' "$rendered_state" | grep -q '"initial_password_file"' \
            || { echo "adapter: passwordFromFile did not render initial_password_file" >&2; exit 1; }
          ! printf '%s' "$rendered_state" | grep -q '"password_file"' \
            || { echo "adapter: passwordFromFile rendered obsolete password_file" >&2; exit 1; }
          printf '%s' "$service" | grep -q '/run/agenix/pink-raven-bot-password' \
            || { echo "adapter: passwordFromFile LoadCredential source missing" >&2; exit 1; }
          printf '%s' "$rendered_state" | grep -q '"post_logout_redirect_uris":\["https://raven.tartanoglu.com/"\]' \
            || { echo "adapter: pink-raven post-logout redirect missing" >&2; exit 1; }
          printf '%s' "$rendered_state" | grep -q '"allowed_origins":\["https://raven.tartanoglu.com"\]' \
            || { echo "adapter: pink-raven allowed origin missing" >&2; exit 1; }
          # Host-owned persons are attached to their group without redefining them.
          printf '%s' "$oauth2"  | grep -q 'internal-tool'   || { echo "adapter: kanidm oauth2 system missing" >&2; exit 1; }
          ! printf '%s' "$persons" | grep -q 'dejana'        || { echo "adapter: host-owned kanidm person was redefined" >&2; exit 1; }
          touch $out
        '';

    # Both Immich provision-token patches must apply cleanly with zero fuzz:
    # legacy (< 3.3.0) against pkgs.immich.src and ESM (>= 3.3.0) against
    # pinned upstream Immich v3.3.0 files.
    immich-patch-applies = let
      immich33Rev = "e3b165609135365302e40a43d94967fdbb2e6888";
      immich33Files = {
        "server/src/commands/index.ts" = pkgs.fetchurl {
          url = "https://raw.githubusercontent.com/immich-app/immich/${immich33Rev}/server/src/commands/index.ts";
          hash = "sha256-IM4IzLoBwcPv1wcW/L4rWpfZOqM47cE+Jgz4KhTTDac=";
        };
        "server/src/dtos/user.dto.spec.ts" = pkgs.fetchurl {
          url = "https://raw.githubusercontent.com/immich-app/immich/${immich33Rev}/server/src/dtos/user.dto.spec.ts";
          hash = "sha256-T8l2m1aPzpN5IXgGA3HvzVHlBBfhk9vicwV6FueYRug=";
        };
        "server/src/dtos/user.dto.ts" = pkgs.fetchurl {
          url = "https://raw.githubusercontent.com/immich-app/immich/${immich33Rev}/server/src/dtos/user.dto.ts";
          hash = "sha256-de+IHeY/j/rZsiAmHqA24QFq1mqRwauLPacGN+hGPe8=";
        };
        "server/src/services/cli.service.spec.ts" = pkgs.fetchurl {
          url = "https://raw.githubusercontent.com/immich-app/immich/${immich33Rev}/server/src/services/cli.service.spec.ts";
          hash = "sha256-5rFZ7sIOhzd6eXxggyH9xdDjMhSc/FIs8hZtE26Vmb4=";
        };
        "server/src/services/cli.service.ts" = pkgs.fetchurl {
          url = "https://raw.githubusercontent.com/immich-app/immich/${immich33Rev}/server/src/services/cli.service.ts";
          hash = "sha256-WYGDKyA+mftHecylTAhrZ/IRh8evStl2LInwS8EdBFE=";
        };
      };
      immich33Patch = self.lib.immich.provisionTokenPatchFor "3.3.0";
    in
      runCommand "immich-patch-applies" {nativeBuildInputs = [pkgs.patch];} ''
        cp -R ${pkgs.immich.src} source
        chmod -R u+w source
        patch --fuzz=0 --batch -d source -p1 --dry-run < ${immichPatch}

        mkdir -p source-3.3
        ${lib.concatStringsSep "\n" (lib.mapAttrsToList (rel: file: ''
            mkdir -p "source-3.3/$(dirname ${lib.escapeShellArg rel})"
            cp ${file} "source-3.3/${rel}"
            chmod u+w "source-3.3/${rel}"
          '')
          immich33Files)}
        patch --fuzz=0 --batch -d source-3.3 -p1 --dry-run < ${immich33Patch}
        touch $out
      '';

    # Structural guard: reqwest TLS features stay per-crate (never unioned), and
    # reqwest is never hoisted into [workspace.dependencies]. This is the cheap,
    # deterministic enforcement of the no-openssl / aarch64-safe invariant.
    tls-feature-isolation = runCommand "tls-feature-isolation" {} ''
      immich='${../crates/immich-provision/Cargo.toml}'
      rauthy='${../crates/rauthy-provision/Cargo.toml}'
      vikunja='${../crates/vikunja-provision/Cargo.toml}'
      root='${../Cargo.toml}'
      grep -q 'rustls-tls"' "$immich" || { echo "immich reqwest must enable rustls-tls"; exit 1; }
      if grep -q 'native-roots' "$immich"; then echo "immich reqwest must NOT enable native-roots (TLS root drift)"; exit 1; fi
      grep -q 'rustls-tls-native-roots' "$rauthy" || { echo "rauthy reqwest must enable rustls-tls-native-roots"; exit 1; }
      grep -q 'rustls-tls-native-roots' "$vikunja" || { echo "vikunja reqwest must enable rustls-tls-native-roots"; exit 1; }
      if grep -qE '^[[:space:]]*reqwest[[:space:]]*=' "$root"; then echo "reqwest must NOT be hoisted into [workspace.dependencies]"; exit 1; fi
      touch $out
    '';

    # License firewall: the permissive dependency graph (provenance-core and the
    # MIT/Apache rauthy crate) must never pull in the AGPL immich-provision crate,
    # and provenance-core itself must stay permissive. The one-directional boundary
    # (AGPL may consume permissive, never the reverse) is enforced structurally.
    license-firewall = runCommand "license-firewall" {} ''
      core='${../crates/provenance-core/Cargo.toml}'
      rauthy='${../crates/rauthy-provision/Cargo.toml}'
      vikunja='${../crates/vikunja-provision/Cargo.toml}'
      grep -q 'license = "MIT OR Apache-2.0"' "$core" || { echo "provenance-core must be MIT OR Apache-2.0"; exit 1; }
      if grep -q 'immich-provision' "$core"; then echo "provenance-core must not depend on the AGPL immich-provision crate"; exit 1; fi
      if grep -q 'immich-provision' "$rauthy"; then echo "rauthy-provision (permissive) must not depend on the AGPL immich-provision crate"; exit 1; fi
      if grep -q 'immich-provision' "$vikunja"; then echo "vikunja-provision (permissive) must not depend on the AGPL immich-provision crate"; exit 1; fi
      touch $out
    '';

    # The root [profile.release] strip must actually reach the release binaries
    # (member profiles are ignored by Cargo — this proves the hoist worked).
    rauthy-binary-stripped =
      runCommand "rauthy-binary-stripped" {nativeBuildInputs = [pkgs.file];}
      ''
        if file -b ${packages.rauthy-provision}/bin/rauthy-provision | grep -q 'not stripped'; then
          echo "rauthy-provision release binary is not stripped (profile.release hoist lost?)" >&2
          exit 1
        fi
        touch $out
      '';
  }
  // lib.optionalAttrs (system == "x86_64-linux") {
    identity-cli-cross-kanidm-args = let
      package = identityCrossPackageSet."identity-cli-aarch64-linux";
    in
      assert args.identity-cli.cargoExtraArgs == "-p identity-cli";
      assert lib.hasInfix "-p identity-cli --no-default-features --features kanidm" package.buildPhase;
      assert package.CARGO_BUILD_TARGET == "aarch64-unknown-linux-gnu";
      assert package.stdenv.hostPlatform.system == "aarch64-linux";
        runCommand "identity-cli-cross-kanidm-args" {} "touch $out";
    # Keep the target package in the ordinary flake check graph so a future
    # change cannot silently reintroduce host objects into the target linker.
    identity-cli-aarch64-linux = runCommand "identity-cli-aarch64-linux-package" {} ''
      test -x ${identityCrossPackageSet."identity-cli-aarch64-linux"}/bin/forgejo-oidc-secret
      touch $out
    '';

    # Crossbow applies this overlay to a cross package set, where top-level
    # clang/mold are target builds and buildPackages ones target the host, so
    # nativeBuildInputs must come from pkgsBuildBuild (native, build-to-build).
    cross-provisioning-tools = let
      crossPkgs = nixpkgs.legacyPackages.${system}.pkgsCross.aarch64-multiplatform.extend self.overlays.default;
      provisioned = [
        "vikunja-provision"
        "rauthy-provision"
        "stalwart016-provision"
      ];
      hasInput = package: input:
        lib.any (candidate: candidate.drvPath == input.drvPath) package.nativeBuildInputs;
      missing =
        lib.filter
        (name:
          !(hasInput crossPkgs.${name} crossPkgs.pkgsBuildBuild.llvmPackages_latest.clang)
          || !(hasInput crossPkgs.${name} crossPkgs.pkgsBuildBuild.mold))
        provisioned;
    in
      assert crossPkgs.stdenv.buildPlatform.system != crossPkgs.stdenv.hostPlatform.system;
      assert crossPkgs.pkgsBuildBuild.llvmPackages_latest.clang.targetPrefix == "";
      assert lib.assertMsg (missing == []) "cross provisioning packages must take clang/mold from pkgsBuildBuild: ${lib.concatStringsSep ", " missing}";
        runCommand "cross-provisioning-tools" {} ''
          touch $out
        '';
  }
