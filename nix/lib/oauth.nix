# Pure-Nix OAuth enrollment and native T3 enrollment manifest primitives.
# Shared by `nixosModules.oauth`, `homeModules.oauth`,
# `nixosModules.t3Enrollment`, and Paradigm 2 owned flakes.
{
  lib,
  credentials ? import ./credentials.nix {inherit lib;},
}: let
  enrollmentIdPattern = import ./oauth-enrollment-id-pattern.nix;

  validateRuntimePath = field: value:
    if credentials.isLiteralRuntimePath value
    then value
    else throw "oauth.mkT3EnrollmentManifest: ${field} must be a literal absolute runtime path string outside the Nix store.";

  validateOptionalRuntimePath = field: value:
    if value == null
    then null
    else validateRuntimePath field value;

  validateCommandString = field: value:
    if lib.isString value && value != ""
    then value
    else throw "oauth.mkT3EnrollmentManifest: ${field} must be a non-empty command string.";

  supportedProfiles = {
    openai = ["chatgpt" "opencode"];
    google = ["drive-file" "drive" "antigravity"];
  };

  isValidEnrollmentId = id:
    lib.isString id && !(builtins.hasContext id) && builtins.match enrollmentIdPattern id != null;

  isValidProviderProfile = provider: profile:
    lib.isString provider
    && !(builtins.hasContext provider)
    && lib.isString profile
    && !(builtins.hasContext profile)
    && builtins.elem profile (supportedProfiles.${provider} or []);

  unitName = user: id: "provenance-oauth-${user}-${id}";

  stateDirectory = user: id: "/var/lib/${unitName user id}";

  isNonEmptyLiteral = value:
    lib.isString value && !(builtins.hasContext value) && value != "";

  # Match crates/provenance-oauth/src/lib.rs Target::validate():
  # host, user, and non-opencode account must be 1..=128 ASCII [A-Za-z0-9_-].
  isTargetIdentifier = value:
    lib.isString value
    && !(builtins.hasContext value)
    && builtins.stringLength value >= 1
    && builtins.stringLength value <= 128
    && builtins.match "[A-Za-z0-9_-]+" value != null;

  # Match Rust char::is_whitespace (White_Space) and C1 char::is_control
  # (U+0080..U+009F) for crates/provenance-oauth/src/opencode.rs valid_label().
  rustWhitespaceChars = builtins.fromJSON ''
    ["\t","\n","\u000b","\u000c","\r"," ","\u0085","\u00a0","\u1680","\u2000","\u2001","\u2002","\u2003","\u2004","\u2005","\u2006","\u2007","\u2008","\u2009","\u200a","\u2028","\u2029","\u202f","\u205f","\u3000"]
  '';
  c1ControlChars = builtins.fromJSON ''
    ["\u0080","\u0081","\u0082","\u0083","\u0084","\u0085","\u0086","\u0087","\u0088","\u0089","\u008a","\u008b","\u008c","\u008d","\u008e","\u008f","\u0090","\u0091","\u0092","\u0093","\u0094","\u0095","\u0096","\u0097","\u0098","\u0099","\u009a","\u009b","\u009c","\u009d","\u009e","\u009f"]
  '';
  stripRustWhitespace = value:
    lib.replaceStrings rustWhitespaceChars (map (_: "") rustWhitespaceChars) value;

  isValidOpencodeLabel = label:
    lib.isString label
    && !(builtins.hasContext label)
    && builtins.stringLength label <= 256
    && !(lib.hasPrefix "-" label)
    && builtins.match ".*[[:cntrl:]].*" label == null
    && !(lib.any (ch: lib.hasInfix ch label) c1ControlChars)
    && stripRustWhitespace label != "";

  isValidTargetAccount = profile: account:
    if profile == "opencode"
    then isValidOpencodeLabel account
    else isTargetIdentifier account;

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
  in
    if !isValidEnrollmentId id
    then throw "oauth.mkEnrollmentManifest: enrollment ID '${toString id}' must match ${enrollmentIdPattern} without Nix string context."
    else if !isValidProviderProfile provider profile
    then throw "oauth.mkEnrollmentManifest: unsupported provider/profile pair '${toString provider}/${toString profile}'."
    else if !isTargetIdentifier user
    then throw "oauth.mkEnrollmentManifest: user '${toString user}' must be a 1..128 character literal identifier ([A-Za-z0-9_-]+) without Nix string context."
    else if !isTargetIdentifier host
    then throw "oauth.mkEnrollmentManifest: host '${toString host}' must be a 1..128 character literal identifier ([A-Za-z0-9_-]+) without Nix string context."
    else if !isValidTargetAccount profile account
    then throw "oauth.mkEnrollmentManifest: account '${toString account}' is invalid for profile '${profile}'."
    else if !(builtins.isList recoveryRecipients && recoveryRecipients != [] && lib.all isNonEmptyLiteral recoveryRecipients)
    then throw "oauth.mkEnrollmentManifest: recoveryRecipients must be a non-empty list of non-empty literal strings without Nix string context."
    else if !(credentials.isLiteralRuntimePath resolvedStateDirectory)
    then throw "oauth.mkEnrollmentManifest: stateDirectory must be a literal absolute runtime path string outside the Nix store."
    else {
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
    manifest = mkEnrollmentManifest spec;
    id = manifest.target.enrollment or manifest.target.provider;
  in
    pkgs.writeText "${unitName manifest.target.user id}.json" (builtins.toJSON manifest);

  mkT3EnrollmentManifest = {
    user,
    baseDir,
    t3 ? "t3",
    desktop ? null,
    peers ? [],
  }: {
    inherit user;
    baseDir = validateRuntimePath "baseDir" baseDir;
    t3 = validateCommandString "t3" t3;
    desktop =
      if desktop == null
      then null
      else validateCommandString "desktop" desktop;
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
            inherit (peer.owner) host;
            t3 = validateCommandString "owner.t3" peer.owner.t3;
            baseDir = validateRuntimePath "owner.baseDir" peer.owner.baseDir;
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
