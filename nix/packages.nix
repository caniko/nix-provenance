# Per-crate crane builders. Each crate gets its OWN isolated cargoArtifacts built
# with `-p <crate>` — NEVER a shared workspace cargoArtifacts, which would union
# immich's `rustls-tls` with rauthy's `rustls-tls-native-roots` and change the
# TLS root of trust. `args` and `cargoArtifacts` are re-exported so the checks
# reuse the exact same isolated deps (identical derivations dedup in the store).
{
  pkgs,
  lib,
  craneLib,
  src,
}: let
  crateVersion = pname: (craneLib.crateNameFromCargoToml {cargoToml = ../crates + "/${pname}/Cargo.toml";}).version;

  mkArgs = pname: {
    inherit src pname;
    version = crateVersion pname;
    strictDeps = true;
    # Build tools must run on the build machine and target it: `pkgs` may be a
    # cross set (the Canix overlay path), where `buildPackages` clang/mold are
    # wrappers targeting the host platform (needing target compiler-rt).
    # pkgsBuildBuild is the plain native toolchain (== pkgs on native sets).
    # llvmPackages_latest tracks the newest cached
    # LLVM; its clang wrapper brings the matching lld/bintools, and mold is
    # selected with -fuse-ld=mold.
    nativeBuildInputs = [pkgs.pkgsBuildBuild.llvmPackages_latest.clang pkgs.pkgsBuildBuild.mold];
    cargoExtraArgs = "-p ${pname}";
    # Tests run as their own checks; keep the package build lean.
    doCheck = false;
  };

  # Like mkArgs but with an explicit version (avoids crateNameFromCargoToml
  # path resolution issues when the Cargo.toml is not at the workspace root).
  buildArgs = pname: ver: {
    inherit src;
    inherit pname;
    version = ver;
    strictDeps = true;
    # Build tools must run on the build machine and target it: `pkgs` may be a
    # cross set (the Canix overlay path), where `buildPackages` clang/mold are
    # wrappers targeting the host platform (needing target compiler-rt).
    # pkgsBuildBuild is the plain native toolchain (== pkgs on native sets).
    # llvmPackages_latest tracks the newest cached
    # LLVM; its clang wrapper brings the matching lld/bintools, and mold is
    # selected with -fuse-ld=mold.
    nativeBuildInputs = [pkgs.pkgsBuildBuild.llvmPackages_latest.clang pkgs.pkgsBuildBuild.mold];
    cargoExtraArgs = "-p ${pname}";
    doCheck = false;
  };

  immichArgs = mkArgs "immich-provision";
  kanidmStateRenderArgs = mkArgs "kanidm-state-render";
  rauthyArgs = mkArgs "rauthy-provision";
  rauthyStateRenderArgs = mkArgs "rauthy-state-render";
  vikunjaArgs = mkArgs "vikunja-provision";
  forgejoArgs = mkArgs "forgejo-provision";
  githubArgs = mkArgs "github-provision";
  identityArgs = mkArgs "identity-cli";
  oauthArgs = mkArgs "provenance-oauth";
  t3EnrollArgs = mkArgs "provenance-t3-enroll";
  rbwArgs = mkArgs "provenance-rbw";
  protonVpnAuthArgs = mkArgs "proton-vpn-auth";
  deltachatAuthArgs = mkArgs "deltachat-auth";
  # stalwart016-provision uses explicit version because crateNameFromCargoToml
  # may not resolve the cargoToml path across evaluation contexts.
  stalwartProvisionArgs = buildArgs "stalwart016-provision" "0.1.0";
  stalwartOauthBootstrapArgs =
    buildArgs "stalwart-oauth-bootstrap" "0.1.0"
    // {
      nativeBuildInputs = [pkgs.pkgsBuildBuild.llvmPackages_latest.clang pkgs.pkgsBuildBuild.mold pkgs.pkg-config];
      buildInputs = [pkgs.dbus];
    };
  tuwunelArgs = mkArgs "tuwunel-provision";
  windmillArgs = mkArgs "windmill-provision";
  n8nArgs = mkArgs "n8n-provision";
  postizArgs = mkArgs "postiz-provision";

  immichDeps = craneLib.buildDepsOnly immichArgs;
  kanidmStateRenderDeps = craneLib.buildDepsOnly kanidmStateRenderArgs;
  rauthyDeps = craneLib.buildDepsOnly rauthyArgs;
  rauthyStateRenderDeps = craneLib.buildDepsOnly rauthyStateRenderArgs;
  vikunjaDeps = craneLib.buildDepsOnly vikunjaArgs;
  forgejoDeps = craneLib.buildDepsOnly forgejoArgs;
  githubDeps = craneLib.buildDepsOnly githubArgs;
  identityDeps = craneLib.buildDepsOnly identityArgs;
  oauthDeps = craneLib.buildDepsOnly oauthArgs;
  t3EnrollDeps = craneLib.buildDepsOnly t3EnrollArgs;
  rbwDeps = craneLib.buildDepsOnly rbwArgs;
  protonVpnAuthDeps = craneLib.buildDepsOnly protonVpnAuthArgs;
  deltachatAuthDeps = craneLib.buildDepsOnly deltachatAuthArgs;
  stalwartProvisionDeps = craneLib.buildDepsOnly stalwartProvisionArgs;
  stalwartOauthBootstrapDeps = craneLib.buildDepsOnly stalwartOauthBootstrapArgs;
  tuwunelDeps = craneLib.buildDepsOnly tuwunelArgs;
  windmillDeps = craneLib.buildDepsOnly windmillArgs;
  n8nDeps = craneLib.buildDepsOnly n8nArgs;
  postizDeps = craneLib.buildDepsOnly postizArgs;
in {
  args = {
    immich-provision = immichArgs;
    kanidm-state-render = kanidmStateRenderArgs;
    rauthy-provision = rauthyArgs;
    rauthy-state-render = rauthyStateRenderArgs;
    vikunja-provision = vikunjaArgs;
    forgejo-provision = forgejoArgs;
    github-provision = githubArgs;
    identity-cli = identityArgs;
    provenance-oauth = oauthArgs;
    provenance-t3-enroll = t3EnrollArgs;
    provenance-rbw = rbwArgs;
    proton-vpn-auth = protonVpnAuthArgs;
    deltachat-auth = deltachatAuthArgs;
    stalwart016-provision = stalwartProvisionArgs;
    stalwart-oauth-bootstrap = stalwartOauthBootstrapArgs;
    tuwunel-provision = tuwunelArgs;
    windmill-provision = windmillArgs;
    n8n-provision = n8nArgs;
    postiz-provision = postizArgs;
  };

  cargoArtifacts = {
    immich-provision = immichDeps;
    kanidm-state-render = kanidmStateRenderDeps;
    rauthy-provision = rauthyDeps;
    rauthy-state-render = rauthyStateRenderDeps;
    vikunja-provision = vikunjaDeps;
    forgejo-provision = forgejoDeps;
    github-provision = githubDeps;
    identity-cli = identityDeps;
    provenance-oauth = oauthDeps;
    provenance-t3-enroll = t3EnrollDeps;
    provenance-rbw = rbwDeps;
    proton-vpn-auth = protonVpnAuthDeps;
    deltachat-auth = deltachatAuthDeps;
    stalwart016-provision = stalwartProvisionDeps;
    stalwart-oauth-bootstrap = stalwartOauthBootstrapDeps;
    tuwunel-provision = tuwunelDeps;
    windmill-provision = windmillDeps;
    n8n-provision = n8nDeps;
    postiz-provision = postizDeps;
  };

  packages = {
    provenance-rbw = craneLib.buildPackage (rbwArgs
      // {
        cargoArtifacts = rbwDeps;
        meta = {
          description = "Durable rbw client state and guarded legacy-state migration";
          mainProgram = "provenance-rbw";
          license = with lib.licenses; [mit asl20];
          platforms = lib.platforms.linux;
        };
      });

    deltachat-auth = craneLib.buildPackage (deltachatAuthArgs
      // {
        cargoArtifacts = deltachatAuthDeps;
        meta = {
          description = "Runtime mailbox login adapter for Delta Chat Desktop";
          mainProgram = "deltachat-auth";
          license = with lib.licenses; [mit asl20];
          platforms = lib.platforms.linux;
        };
      });

    proton-vpn-auth = craneLib.buildPackage (protonVpnAuthArgs
      // {
        cargoArtifacts = protonVpnAuthDeps;
        meta = {
          description = "Runtime credential and TOTP login adapter for Proton VPN";
          mainProgram = "proton-vpn-auth";
          license = with lib.licenses; [mit asl20];
          platforms = lib.platforms.linux;
        };
      });

    provenance-oauth = craneLib.buildPackage (oauthArgs
      // {
        cargoArtifacts = oauthDeps;
        nativeBuildInputs = oauthArgs.nativeBuildInputs ++ [pkgs.makeWrapper];
        postInstall = ''
          wrapProgram $out/bin/provenance-oauth --prefix PATH : ${lib.makeBinPath [pkgs.coreutils]}
        '';
        meta = {
          description = "Host-scoped OAuth enrollment and shared access credentials";
          mainProgram = "provenance-oauth";
          license = with lib.licenses; [mit asl20];
          platforms = lib.platforms.linux;
        };
      });

    provenance-t3-enroll = craneLib.buildPackage (t3EnrollArgs
      // {
        cargoArtifacts = t3EnrollDeps;
        nativeBuildInputs = t3EnrollArgs.nativeBuildInputs ++ [pkgs.makeWrapper];
        postInstall = ''
          wrapProgram $out/bin/provenance-t3-enroll --prefix PATH : ${lib.makeBinPath [pkgs.qrencode]}
        '';
        meta = {
          description = "Native T3/M3 Code environment and client enrollment for one existing Unix user";
          mainProgram = "provenance-t3-enroll";
          license = with lib.licenses; [mit asl20];
          platforms = lib.platforms.linux;
        };
      });

    oauth-adapters = pkgs.runCommand "provenance-oauth-adapters" {} ''
      mkdir -p $out/share/provenance-oauth
      cp ${../adapters/oauth}/{access,opencode,omp}.mjs ${../adapters/oauth}/server.js $out/share/provenance-oauth/
    '';

    identity-cli = craneLib.buildPackage (identityArgs
      // {
        cargoArtifacts = identityDeps;
        meta = {
          description = "Identity administration CLI for Kanidm and Bitwarden-backed workflows";
          mainProgram = "identity-cli";
          license = [lib.licenses.mpl20];
        };
      });

    immich-provision = craneLib.buildPackage (immichArgs
      // {
        cargoArtifacts = immichDeps;
        meta = {
          description = "Declarative Immich identity provisioning for NixOS and Kanidm";
          mainProgram = "immich-provision";
          license = [lib.licenses.agpl3Only];
        };
      });

    kanidm-state-render = craneLib.buildPackage (kanidmStateRenderArgs
      // {
        cargoArtifacts = kanidmStateRenderDeps;
        meta = {
          description = "Offline generic renderer for kanidm-provision JSON";
          mainProgram = "kanidm-state-render";
          license = with lib.licenses; [mit asl20];
        };
      });

    rauthy-provision = craneLib.buildPackage (rauthyArgs
      // {
        cargoArtifacts = rauthyDeps;
        meta = {
          description = "Declarative provisioning client for Rauthy (users, groups, roles, OIDC clients)";
          mainProgram = "rauthy-provision";
          license = with lib.licenses; [mit asl20];
        };
      });

    rauthy-state-render = craneLib.buildPackage (rauthyStateRenderArgs
      // {
        cargoArtifacts = rauthyStateRenderDeps;
        meta = {
          description = "Offline generic renderer for rauthy-provision state JSON";
          mainProgram = "rauthy-state-render";
          license = with lib.licenses; [mit asl20];
        };
      });

    vikunja-provision = craneLib.buildPackage (vikunjaArgs
      // {
        cargoArtifacts = vikunjaDeps;
        meta = {
          description = "Declarative provisioning client for Vikunja teams and memberships";
          mainProgram = "vikunja-provision";
          license = with lib.licenses; [mit asl20];
        };
      });

    forgejo-provision = craneLib.buildPackage (forgejoArgs
      // {
        cargoArtifacts = forgejoDeps;
        meta = {
          description = "Declarative Forgejo SSH public-key provisioning";
          mainProgram = "forgejo-provision";
          license = with lib.licenses; [mit asl20];
        };
      });

    github-provision = craneLib.buildPackage (githubArgs
      // {
        cargoArtifacts = githubDeps;
        meta = {
          description = "Declarative GitHub account keys and repository collaborators";
          mainProgram = "github-provision";
          license = with lib.licenses; [mit asl20];
        };
      });

    stalwart016-provision = craneLib.buildPackage (stalwartProvisionArgs
      // {
        cargoArtifacts = stalwartProvisionDeps;
        meta = {
          description = "Recovery-mode provisioner for Stalwart Mail Server 0.16";
          mainProgram = "stalwart016-provision";
          license = with lib.licenses; [mit asl20];
        };
      });

    stalwart-oauth-bootstrap = craneLib.buildPackage (stalwartOauthBootstrapArgs
      // {
        cargoArtifacts = stalwartOauthBootstrapDeps;
        meta = {
          description = "Non-interactive Stalwart OAuth refresh-token bootstrap";
          mainProgram = "stalwart-oauth-bootstrap";
          license = with lib.licenses; [mit asl20];
        };
      });

    tuwunel-provision = craneLib.buildPackage (tuwunelArgs
      // {
        cargoArtifacts = tuwunelDeps;
        meta = {
          description = "Declarative provisioning client for Tuwunel Matrix users with auto-bootstrap";
          mainProgram = "tuwunel-provision";
          license = [lib.licenses.agpl3Only];
        };
      });

    windmill-provision = craneLib.buildPackage (windmillArgs
      // {
        cargoArtifacts = windmillDeps;
        meta = {
          description = "Declarative Windmill superadmin, operator login, workspace and token bootstrap";
          mainProgram = "windmill-provision";
          license = with lib.licenses; [mit asl20];
        };
      });

    n8n-provision = craneLib.buildPackage (n8nArgs
      // {
        cargoArtifacts = n8nDeps;
        meta = {
          description = "Declarative n8n owner and credential bootstrap";
          mainProgram = "n8n-provision";
          license = with lib.licenses; [mit asl20];
        };
      });

    postiz-provision = craneLib.buildPackage (postizArgs
      // {
        cargoArtifacts = postizDeps;
        meta = {
          description = "Declarative Postiz OIDC wiring and automatic Organization API key gathering";
          mainProgram = "postiz-provision";
          license = with lib.licenses; [mit asl20];
        };
      });
  };
}
