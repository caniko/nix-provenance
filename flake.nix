{
  description = "Declarative identity & OIDC provisioning for NixOS, Kanidm, and Rauthy (monorepo)";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
    # Test-only: the nixpkgs revision Canix/Atlas runs, which carries windmill
    # 1.839.0. The Windmill VM test runs against it as well as against the
    # default nixpkgs because the tenant writes Windmill's `password` table.
    nixpkgs-windmill.url = "github:NixOS/nixpkgs/02c087f3fe673c9e317f206a627cb6b910336dbe";
    harbor-rs = {
      url = "git+https://github.com/caniko/harbor-rs.git?ref=trunk&rev=3017b628b3a0603c2ebf7347a46951e8457ad414";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    # rust-overlay and crane are re-exported by harbor-rs; follow them through.
    rust-overlay.follows = "harbor-rs/rust-overlay";
    crane.follows = "harbor-rs/crane";
    rauthy-src = {
      # PR2 review-fix source: feat(bootstrap) generated API key tokens.
      # Keep this commit-pinned because the original branch was deleted.
      url = "git+https://github.com/caniko/rauthy?rev=bdcabc50862c73f215506805980d486889a3f3d3";
      flake = false;
    };
    plinth = {
      url = "git+https://github.com/caniko/plinth.git";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = {
    self,
    nixpkgs,
    nixpkgs-windmill,
    flake-utils,
    harbor-rs,
    rust-overlay,
    crane,
    rauthy-src,
    plinth,
    ...
  }:
    flake-utils.lib.eachDefaultSystem (
      system: let
        pkgs = import nixpkgs {
          inherit system;
          overlays = [
            (import rust-overlay)
          ];
        };
        inherit (pkgs) lib;
        toolchain = harbor-rs.lib.mkToolchain {
          inherit pkgs;
          toolchainProfile = "nightly";
          crossTargets = [];
        };
        inherit (toolchain) rustToolchain craneLib;
        cross = harbor-rs.lib.mkCross {inherit pkgs system;};
        src = craneLib.cleanCargoSource ./.;

        crates = import ./nix/packages.nix {
          inherit pkgs;
          inherit lib;
          inherit craneLib src;
        };
        identityCrossPackageSet =
          if system == "x86_64-linux"
          then
            harbor-rs.lib.mkCrossPackages {
              inherit pkgs craneLib cross;
              pname = "identity-cli";
              commonArgs = crates.args.identity-cli;
              targets = ["aarch64-linux"];
              # ponytail: disable cross sccache until harbor-rs keeps Cargo and rustc on the build platform.
              buildCache = null;
              targetArgs.aarch64-linux = {
                stdenv = cross.linuxAarch64.pkgsCross.stdenv;
                cargoExtraArgs = "-p identity-cli --no-default-features --features kanidm";
              };
              toolchainArgs = {
                inherit pkgs;
                toolchainProfile = "nightly";
                crossTargets = ["aarch64-unknown-linux-gnu"];
              };
            }
          else {};
        packages =
          crates.packages
          // lib.optionalAttrs (system == "x86_64-linux") {
            "identity-cli-aarch64-linux" = identityCrossPackageSet."identity-cli-aarch64-linux";
          }
          // {
            docs = docsPackage;
            inherit (pkgs) forgejo-cli;
            forgejo-cli-nushell-completion = fjNushellCompletion;
            site = pkgs.runCommand "nix-provenance-site" {} ''
              mkdir -p $out
              cp -rL --no-preserve=mode ${docsPackage}/. $out/
              printf '%s\n' "nix-provenance.tartanoglu.com" > $out/.domains
            '';
            rauthy-vikunja-groups = pkgs.rauthy.overrideAttrs (old: {
              src = rauthy-src;
              cargoDeps = pkgs.rustPlatform.fetchCargoVendor {
                src = rauthy-src;
                hash = "sha256-wNLKdfFVfXUc5BhX9McitliEnc1WKytgo53LiAQHlqA=";
              };
              npmDeps = pkgs.fetchNpmDeps {
                src = "${rauthy-src}/frontend";
                hash = "sha256-w3x+dUfmJ4H82wX87C3UHEJ5Ls4v6lsn7kKOxvRJY8g=";
              };
              nativeBuildInputs =
                (builtins.filter
                  (input: !(lib.hasPrefix "wasm-bindgen-cli-" (input.name or "")))
                  (old.nativeBuildInputs or []))
                ++ [pkgs.wasm-bindgen-cli];
              preBuild = ''
                pushd src/wasm-modules
                wasm-pack build -d ../../frontend/src/wasm/spow --no-pack --mode no-install --out-name spow --features spow
                wasm-pack build -d ../../frontend/src/wasm/md --no-pack --mode no-install --out-name md --features md
                popd
                pushd "$npmRoot"
                npm run build
                popd
              '';
            });
          };

        fjNushellCompletion = pkgs.runCommand "forgejo-cli-nushell-completion-${pkgs.forgejo-cli.version}" {} ''
          completion="$out/share/nushell/vendor/autoload/fj.nu"
          mkdir -p "$(dirname "$completion")"
          ${lib.getExe pkgs.forgejo-cli} completion nushell > "$completion"
          substituteInPlace "$completion" \
            --replace-fail '    [OWNER]/NAME: string' '    owner_name: string'
          ${lib.getExe pkgs.nushell} --commands "nu-check --debug '$completion'"
        '';

        docsPackage = pkgs.stdenv.mkDerivation {
          pname = "nix-provenance-docs";
          version = "unstable";
          src = builtins.path {
            name = "nix-provenance-docs-src";
            path = ./docs;
          };
          nativeBuildInputs = [pkgs.mdbook];
          phases = ["buildPhase" "installPhase"];
          buildPhase = ''
            cp -r --no-preserve=mode "$src" docs
            chmod -R u+w docs
            mdbook build docs
          '';
          installPhase = ''
            cp -r docs/book "$out"
          '';
        };

        atticAdapter = harbor-rs.lib.mkAdapter {
          attic = {
            endpoint = "https://attic.candee.baby";
            cache = "canix";
          };
        };
      in {
        inherit packages;

        checks = import ./nix/checks.nix {
          inherit pkgs nixpkgs craneLib src self system;
          inherit lib;
          inherit packages;
          inherit (crates) args cargoArtifacts;
          inherit identityCrossPackageSet;
          docs = docsPackage;
        };

        # Build VM tests only through the KVM-enabled Simit matrix, not `nix flake check`.
        nixosTests = lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
          oauth-vmtest = import ./nix/modules/test/oauth-vmtest.nix {inherit pkgs self;};
          stalwart016-vmtest = import ./nix/modules/test/stalwart016-vmtest.nix {inherit pkgs self;};
          stalwart016-proxy-vmtest = import ./nix/modules/test/stalwart016-proxy-vmtest.nix {inherit pkgs self;};
          tuwunel-private-rooms-vmtest = import ./nix/modules/test/tuwunel-private-rooms-vmtest.nix {inherit pkgs self;};
          n8n-bootstrap-vmtest = import ./nix/modules/test/n8n-bootstrap-vmtest.nix {inherit pkgs self;};
          windmill-bootstrap-vmtest = import ./nix/modules/test/windmill-bootstrap-vmtest.nix {inherit pkgs self;};
          # Test Atlas's Windmill 1.839.0 too, including a tagged worker that locks the Bun script.
          windmill-bootstrap-atlas-vmtest = import ./nix/modules/test/windmill-bootstrap-vmtest.nix {
            inherit pkgs self;
            windmillPackage = (import nixpkgs-windmill {inherit system;}).windmill;
            scriptLanguage = "bun";
            scriptTag = "hub";
            runWorker = true;
            nameSuffix = "-atlas";
          };
        };

        devShells.default = harbor-rs.lib.mkDevShell {
          inherit pkgs craneLib cross;
          packages = [pkgs.cargo-nextest pkgs.rust-analyzer pkgs.jq pkgs.alejandra pkgs.treefmt pkgs.mdbook pkgs.dbus pkgs.python3 pkgs.util-linux];
          cargoConfig = harbor-rs.lib.mkCargoConfig {
            inherit pkgs;
            channel = "nightly";
          };
          enableOsxcrossEnv = false;
          enableWindowsEnv = false;
        };

        apps.push-cache = harbor-rs.lib.mkAtticPush {
          inherit pkgs;
          adapter = atticAdapter;
          paths = builtins.attrValues packages;
        };

        # Simit prebuild publication on trunk (secret ATTIC_TOKEN) of the
        # packages Canix consumes; CI runs it on x86_64-linux only.
        apps.push-flake-inputs = harbor-rs.lib.mkAtticPush {
          inherit pkgs;
          adapter = atticAdapter;
          flake = ".";
          paths = with packages; [
            forgejo-cli-nushell-completion
            forgejo-provision
            identity-cli
            immich-provision
            kanidm-state-render
            proton-vpn-auth
            deltachat-auth
            provenance-oauth
            provenance-rbw
            provenance-t3-enroll
            rauthy-state-render
            stalwart-oauth-bootstrap
            tuwunel-provision
            windmill-provision
            n8n-provision
            postiz-provision
          ];
        };

        apps.deploy-pages = plinth.lib.${system}.mkDeployPagesApp {
          domain = "nix-provenance.tartanoglu.com";
        };

        formatter = pkgs.writeShellApplication {
          name = "treefmt";
          runtimeInputs = [pkgs.treefmt pkgs.alejandra rustToolchain];
          text = ''exec treefmt "$@"'';
        };
      }
    )
    // {
      # System-independent pure-Nix helpers (see nix/lib/default.nix).
      lib = import ./nix/lib/default.nix {
        inherit (nixpkgs) lib;
        inherit self;
      };

      # One named NixOS module per tenant. Rauthy consumers should import both
      # `rauthyServer` (the server service) and `rauthy` (the provisioner)
      # until nixpkgs ships `services.rauthy` on the supported branch.
      nixosModules = {
        t3codeCredentials = import ./nix/modules/adapter/t3code-credentials.nix {inherit self;};
        t3Enrollment = import ./nix/modules/adapter/t3-enrollment.nix {inherit self;};
        # Keyed: every canix enrollment module imports it, so repeats must dedupe.
        oauth = {
          key = "nix-provenance#nixosModules.oauth";
          imports = [(import ./nix/modules/oauth.nix {inherit self;})];
        };
        mailserverRelay = import ./nix/modules/config-only/mailserver-relay.nix {inherit self;};
        alps = import ./nix/modules/config-only/alps.nix;
        immich = import ./nix/modules/service-oidc/immich.nix {inherit self;};
        rauthyServer = import ./nix/modules/idp/rauthy-server.nix;
        rauthy = import ./nix/modules/idp/rauthy.nix {inherit self;};
        vikunja = import ./nix/modules/config-only/vikunja.nix {inherit self;};
        ntfy = import ./nix/modules/config-only/ntfy.nix {inherit self;};
        vikunjaProvision = import ./nix/modules/service-oidc/vikunja.nix {inherit self;};
        forgejo = import ./nix/modules/service-oidc/forgejo.nix {inherit self;};
        stalwart = import ./nix/modules/ldap/stalwart.nix {inherit self;};
        stalwart016 = import ./nix/modules/mail/stalwart016.nix {inherit self;};
        kanidmCredentials = import ./nix/modules/kanidm/credentials.nix {inherit self;};
        externalApp = import ./nix/modules/adapter/external-app.nix {inherit self;};
        identityCli = import ./nix/modules/adapter/identity-cli.nix {inherit self;};
        tuwunel = import ./nix/modules/config-only/tuwunel.nix {inherit self;};
        windmillProvision = import ./nix/modules/service-bootstrap/windmill.nix {inherit self;};
        n8nProvision = import ./nix/modules/service-bootstrap/n8n.nix {inherit self;};
        postizProvision = import ./nix/modules/service-oidc/postiz.nix {inherit self;};
        default = {imports = [self.nixosModules.rauthy];};
      };

      homeModules = {
        claude-code = import ./nix/modules/home/claude-code.nix {inherit self;};
        rbw = import ./nix/modules/home/rbw.nix {inherit self;};
        proton-vpn = import ./nix/modules/home/proton-vpn.nix {inherit self;};
        deltachat = import ./nix/modules/home/deltachat.nix {inherit self;};
        oauth = {
          key = "nix-provenance#homeModules.oauth";
          imports = [(import ./nix/modules/home/oauth.nix {inherit self;})];
        };
        fj = import ./nix/modules/home/fj.nix {inherit self;};
        stalwart-oauth-bootstrap = import ./nix/modules/home/stalwart-oauth-bootstrap.nix {inherit self;};
        github = import ./nix/modules/home/github.nix {inherit self;};
        t3Enrollment = import ./nix/modules/home/t3-enrollment.nix {inherit self;};
        antigravity = {
          key = "nix-provenance#homeModules.antigravity";
          imports = [(import ./nix/modules/home/antigravity.nix {inherit self;})];
        };
      };

      # Crossbow consumers build this package on Atlas and select it through
      # the namespaced crossPackages interface rather than falling back to a
      # native package derivation with a target linker.
      crossPackages.x86_64-linux.aarch64-linux.identity-cli =
        self.packages.x86_64-linux."identity-cli-aarch64-linux";

      overlays.default = final: _prev: let
        craneLib = crane.mkLib final;
        src = craneLib.cleanCargoSource ./.;
        crates = import ./nix/packages.nix {
          pkgs = final;
          inherit (final) lib;
          inherit craneLib src;
        };
        nativeWasmToolPath = final.lib.makeBinPath [
          final.pkgsBuildBuild.cargo
          final.pkgsBuildBuild.rustc
          final.pkgsBuildBuild.wasm-bindgen-cli
          final.pkgsBuildBuild.wasm-pack
        ];
        rauthyVikunjaGroups = final.rauthy.overrideAttrs (old: {
          src = rauthy-src;
          cargoDeps = final.rustPlatform.fetchCargoVendor {
            src = rauthy-src;
            hash = "sha256-wNLKdfFVfXUc5BhX9McitliEnc1WKytgo53LiAQHlqA=";
          };
          npmDeps = final.fetchNpmDeps {
            src = "${rauthy-src}/frontend";
            hash = "sha256-w3x+dUfmJ4H82wX87C3UHEJ5Ls4v6lsn7kKOxvRJY8g=";
          };
          nativeBuildInputs =
            (builtins.filter
              (input: !(final.lib.hasPrefix "wasm-bindgen-cli-" (input.name or "")))
              (old.nativeBuildInputs or []))
            ++ [final.wasm-bindgen-cli];
          preBuild = ''
            pushd src/wasm-modules
            (
              export PATH=${nativeWasmToolPath}:$PATH
              export CARGO=${final.pkgsBuildBuild.cargo}/bin/cargo
              export RUSTC=${final.pkgsBuildBuild.rustc}/bin/rustc
              unset CARGO_BUILD_TARGET
              wasm-pack build -d ../../frontend/src/wasm/spow --no-pack --mode no-install --out-name spow --features spow
              wasm-pack build -d ../../frontend/src/wasm/md --no-pack --mode no-install --out-name md --features md
            )
            popd
            pushd "$npmRoot"
            npm run build
            popd
          '';
        });
      in {
        inherit (crates.packages) identity-cli immich-provision kanidm-state-render rauthy-provision rauthy-state-render vikunja-provision forgejo-provision github-provision provenance-t3-enroll stalwart016-provision tuwunel-provision windmill-provision n8n-provision postiz-provision;
        rauthy-vikunja-groups = rauthyVikunjaGroups;
      };
    };
}
