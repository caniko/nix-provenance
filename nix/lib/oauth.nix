# Pure-Nix OAuth enrollment and native T3 enrollment manifest primitives.
# Shared by `nixosModules.oauth`, `homeModules.oauth`,
# `nixosModules.t3Enrollment`, and Paradigm 2 owned flakes.
{
  lib,
  credentials ? import ./credentials.nix {inherit lib;},
}: let
  enrollmentIdPattern = import ./oauth-enrollment-id-pattern.nix;

  validateOptionalRuntimePath = field: value:
    if value == null
    then null
    else if credentials.isLiteralRuntimePath value
    then value
    else throw "oauth.mkT3EnrollmentManifest: ${field} must be a literal absolute runtime path string outside the Nix store.";

  supportedProfiles = {
    openai = ["chatgpt" "opencode"];
    google = ["drive-file" "drive" "antigravity"];
  };

  isValidEnrollmentId = id:
    lib.isString id && !(builtins.hasContext id) && builtins.match enrollmentIdPattern id != null;

  isValidProviderProfile = provider: profile:
    builtins.elem profile (supportedProfiles.${provider} or []);

  unitName = user: id: "provenance-oauth-${user}-${id}";

  stateDirectory = user: id: "/var/lib/${unitName user id}";

  mkEnrollmentManifest = {
    host,
    user,
    provider,
    profile,
    account ? "default",
    recoveryRecipients,
    enrollment ? null,
    stateDirectory ? null,
  }: let
    id =
      if enrollment != null
      then enrollment
      else provider;
    resolvedStateDirectory =
      if stateDirectory != null
      then stateDirectory
      else "/var/lib/${unitName user id}";
  in {
    version = 1;
    target =
      {
        inherit host user provider profile account;
      }
      // lib.optionalAttrs (enrollment != null) {inherit enrollment;};
    stateDirectory = resolvedStateDirectory;
    inherit recoveryRecipients;
  };

  mkEnrollmentManifestFile = pkgs: spec: let
    id =
      if (spec.enrollment or null) != null
      then spec.enrollment
      else spec.provider;
  in
    pkgs.writeText "${unitName spec.user id}.json" (builtins.toJSON (mkEnrollmentManifest spec));

  mkT3EnrollmentManifest = {
    user,
    baseDir,
    t3 ? "t3",
    desktop ? null,
    peers ? [],
  }: {
    inherit user baseDir t3 desktop;
    peers =
      map (peer: {
        environmentId = peer.environmentId or null;
        inherit (peer) access;
        urls = peer.urls or [];
        pairingCodeFile = validateOptionalRuntimePath "pairingCodeFile" (peer.pairingCodeFile or null);
        owner =
          if (peer.owner or null) == null
          then null
          else {
            inherit (peer.owner) host t3 baseDir;
          };
        desktop =
          if (peer.desktop or null) == null
          then null
          else {
            bearer =
              if (peer.desktop.bearer or null) == null
              then null
              else {
                inherit (peer.desktop.bearer) httpBaseUrl wsBaseUrl;
                credentialFile = validateOptionalRuntimePath "desktop.bearer.credentialFile" (peer.desktop.bearer.credentialFile or null);
              };
            ssh =
              if (peer.desktop.ssh or null) == null
              then null
              else {
                inherit (peer.desktop.ssh) alias hostname;
                username = peer.desktop.ssh.username or null;
                port = peer.desktop.ssh.port or null;
                credentialFile = validateOptionalRuntimePath "desktop.ssh.credentialFile" (peer.desktop.ssh.credentialFile or null);
              };
          };
      })
      peers;
  };
in {
  inherit
    enrollmentIdPattern
    supportedProfiles
    isValidEnrollmentId
    isValidProviderProfile
    unitName
    stateDirectory
    mkEnrollmentManifest
    mkEnrollmentManifestFile
    mkT3EnrollmentManifest
    ;
}
