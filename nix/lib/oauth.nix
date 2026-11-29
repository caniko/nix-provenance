# Pure-Nix OAuth enrollment and native T3 enrollment manifest primitives.
# Shared by `nixosModules.oauth`, `homeModules.oauth`,
# `nixosModules.t3Enrollment`, and Paradigm 2 owned flakes.
{
  lib,
  credentials ? import ./credentials.nix {inherit lib;},
}: let
  enrollmentIdPattern = import ./oauth-enrollment-id-pattern.nix;

  # Match Rust char::is_whitespace (White_Space) and C1 char::is_control
  # (U+0080..U+009F).
  rustWhitespaceChars = builtins.fromJSON ''
    ["\t","\n","\u000b","\u000c","\r"," ","\u0085","\u00a0","\u1680","\u2000","\u2001","\u2002","\u2003","\u2004","\u2005","\u2006","\u2007","\u2008","\u2009","\u200a","\u2028","\u2029","\u202f","\u205f","\u3000"]
  '';
  c1ControlChars = builtins.fromJSON ''
    ["\u0080","\u0081","\u0082","\u0083","\u0084","\u0085","\u0086","\u0087","\u0088","\u0089","\u008a","\u008b","\u008c","\u008d","\u008e","\u008f","\u0090","\u0091","\u0092","\u0093","\u0094","\u0095","\u0096","\u0097","\u0098","\u0099","\u009a","\u009b","\u009c","\u009d","\u009e","\u009f"]
  '';
  hasNoControlChars = value:
    builtins.match ".*[[:cntrl:]].*" value
    == null
    && !(lib.any (ch: lib.hasInfix ch value) c1ControlChars);

  maxPathOrUrlBytes = 2048;

  isAbsolutePath = value:
    lib.isString value
    && builtins.stringLength value <= maxPathOrUrlBytes
    && lib.hasPrefix "/" value
    && value != "/"
    && !lib.hasInfix "//" value
    && !lib.hasInfix "/./" value
    && !lib.hasInfix "/../" value
    && !(lib.hasSuffix "/." value)
    && !(lib.hasSuffix "/.." value)
    && hasNoControlChars value;

  isRuntimeDirectoryPath = value:
    isAbsolutePath value
    && !(builtins.hasContext value)
    && value != "/nix/store"
    && !lib.hasPrefix "/nix/store/" value
    && value != builtins.storeDir
    && !lib.hasPrefix "${builtins.storeDir}/" value;

  # Match crates/provenance-t3-enroll/src/lib.rs validate_runtime_path():
  # private runtime files opened directly by provenance-t3-enroll (not passed
  # through systemd LoadCredential syntax), rejecting store paths, Nix string
  # context, traversal, control chars, and Rust-reserved ['%', ':', '\\'] while
  # preserving ordinary filename characters such as spaces and brackets.
  isT3PrivateFilePath = value:
    isRuntimeDirectoryPath value
    && !(lib.any (char: lib.hasInfix char value) ["%" ":" "\\"]);

  isCommandPath = value:
    lib.isString value
    && value != ""
    && builtins.stringLength value <= maxPathOrUrlBytes
    && hasNoControlChars value
    && (
      if lib.hasInfix "/" value
      then isAbsolutePath value
      else builtins.match "[A-Za-z0-9._+-]+" value != null
    );

  validateRuntimeDirectory = field: value:
    if isRuntimeDirectoryPath value
    then value
    else throw "oauth.mkT3EnrollmentManifest: ${field} must be a normalized absolute runtime directory string outside the Nix store without Nix string context.";

  validateT3PrivateFile = field: value:
    if isT3PrivateFilePath value
    then value
    else throw "oauth.mkT3EnrollmentManifest: ${field} must be a bounded normalized private runtime file string outside the Nix store without reserved characters or Nix string context.";

  validateOptionalT3PrivateFile = field: value:
    if value == null
    then null
    else validateT3PrivateFile field value;

  validateCommandPath = field: value:
    if isCommandPath value
    then value
    else throw "oauth.mkT3EnrollmentManifest: ${field} must be an absolute path or bare command name string.";

  validateAbsoluteCommandPath = field: value:
    if isAbsolutePath value
    then value
    else throw "oauth.mkT3EnrollmentManifest: ${field} must be an explicit normalized absolute path string.";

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

  # Match crates/provenance-oauth/src/lib.rs Target::validate():
  # host, user, and non-opencode account must be 1..=128 ASCII [A-Za-z0-9_-].
  isTargetIdentifier = value:
    lib.isString value
    && !(builtins.hasContext value)
    && builtins.stringLength value >= 1
    && builtins.stringLength value <= 128
    && builtins.match "[A-Za-z0-9_-]+" value != null;

  stripRustWhitespace = value:
    lib.replaceStrings rustWhitespaceChars (map (_: "") rustWhitespaceChars) value;

  isValidOpencodeLabel = label:
    lib.isString label
    && !(builtins.hasContext label)
    && builtins.stringLength label <= 256
    && !(lib.hasPrefix "-" label)
    && hasNoControlChars label
    && stripRustWhitespace label != "";

  isValidTargetAccount = profile: account:
    if profile == "opencode"
    then isValidOpencodeLabel account
    else isTargetIdentifier account;

  # Eval-time format guard for public recipients accepted by
  # crates/provenance-oauth/src/age_file.rs (full Bech32 checksum and SSH
  # wire-format verification runs at runtime in provenance-oauth):
  # - age X25519 public key: age1<58 lowercase bech32> or AGE1<58 uppercase bech32>
  # - age plugin public recipient: age1<plugin>1<bech32> or AGE1<PLUGIN>1<BECH32>
  #   (plugin names allow [a-z0-9.+_-] matching age-core; never AGE-PLUGIN-* identities)
  # - SSH public key: ssh-ed25519 or ssh-rsa <base64> [comment] (never PEM private keys)
  # Rejects private keys (AGE-SECRET-KEY-*, AGE-PLUGIN-*, PEM blocks), control
  # characters, surrounding whitespace, and Nix string context.
  isPublicRecoveryRecipient = value:
    lib.isString value
    && !(builtins.hasContext value)
    && hasNoControlChars value
    && !(lib.any (ws: lib.hasPrefix ws value || lib.hasSuffix ws value) rustWhitespaceChars)
    && (
      builtins.match "age1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{58}" value
      != null
      || builtins.match "AGE1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}" value != null
      || builtins.match "age1[a-z0-9.+_-]+1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{6,}" value != null
      || builtins.match "AGE1[A-Z0-9.+_-]+1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{6,}" value != null
      || builtins.match "(ssh-ed25519|ssh-rsa) [A-Za-z0-9+/]{32,}={0,2}( .+)?" value != null
    );

  # Strip trailing SSH comments before serialization so arbitrary comment text
  # cannot carry private material into the Nix store.
  normalizePublicRecoveryRecipient = value:
    if lib.hasPrefix "ssh-ed25519 " value || lib.hasPrefix "ssh-rsa " value
    then let
      parts = lib.splitString " " value;
    in "${builtins.elemAt parts 0} ${builtins.elemAt parts 1}"
    else value;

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
    else if !(builtins.isList recoveryRecipients && recoveryRecipients != [] && lib.all isPublicRecoveryRecipient recoveryRecipients)
    then throw "oauth.mkEnrollmentManifest: recoveryRecipients must be a non-empty list of public age X25519, SSH (ssh-ed25519/ssh-rsa), or age plugin recipient strings without Nix string context."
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
      recoveryRecipients = map normalizePublicRecoveryRecipient recoveryRecipients;
    };

  mkEnrollmentManifestFile = pkgs: spec: let
    manifest = mkEnrollmentManifest spec;
    id = manifest.target.enrollment or manifest.target.provider;
  in
    pkgs.writeText "${unitName manifest.target.user id}.json" (builtins.toJSON manifest);

  ipv4Octet = "(0|[1-9][0-9]?|1[0-9]{2}|2[0-4][0-9]|25[0-5])";
  isValidIpv4 = value:
    builtins.match "${ipv4Octet}\\.${ipv4Octet}\\.${ipv4Octet}\\.${ipv4Octet}" value != null;
  isHex16 = value:
    builtins.match "[0-9a-fA-F]{1,4}" value != null;
  # Match Rust std::net::Ipv6Addr::from_str without relying on builtins.fromTOML.
  isValidIpv6 = host: let
    halves = lib.splitString "::" host;
    numHalves = builtins.length halves;
  in
    if numHalves == 1
    then let
      groups = lib.splitString ":" host;
      hasIpv4 = lib.hasInfix "." (lib.last groups);
    in
      if hasIpv4
      then
        builtins.length groups
        == 7
        && lib.all isHex16 (lib.init groups)
        && isValidIpv4 (lib.last groups)
      else builtins.length groups == 8 && lib.all isHex16 groups
    else if numHalves == 2
    then let
      leftStr = builtins.head halves;
      rightStr = builtins.elemAt halves 1;
      left =
        if leftStr == ""
        then []
        else lib.splitString ":" leftStr;
      right =
        if rightStr == ""
        then []
        else lib.splitString ":" rightStr;
      hasIpv4 = right != [] && lib.hasInfix "." (lib.last right);
    in
      if hasIpv4
      then let
        rightHex = lib.init right;
      in
        builtins.length left
        + builtins.length rightHex
        <= 5
        && lib.all isHex16 (left ++ rightHex)
        && isValidIpv4 (lib.last right)
      else
        builtins.length left
        + builtins.length right
        <= 7
        && lib.all isHex16 (left ++ right)
    else false;

  isValidPort = portStr:
    builtins.match "0*[1-9][0-9]{0,4}" portStr
    != null
    && lib.toIntBase10 portStr <= 65535;

  isValidOriginAuthority = authority:
    if authority == "" || lib.any (ch: lib.hasInfix ch authority) ["/" "?" "#" "@"]
    then false
    else if lib.hasPrefix "[" authority
    then let
      parts = lib.splitString "]" (lib.removePrefix "[" authority);
      host = builtins.head parts;
      tail = builtins.elemAt parts 1;
    in
      builtins.length parts
      == 2
      && host != ""
      && isValidIpv6 host
      && (tail == "" || (lib.hasPrefix ":" tail && isValidPort (lib.removePrefix ":" tail)))
    else let
      parts = lib.splitString ":" authority;
      host = builtins.head parts;
    in
      builtins.length parts
      <= 2
      && host != ""
      && builtins.match "[A-Za-z0-9._-]+" host != null
      && (builtins.length parts == 1 || isValidPort (builtins.elemAt parts 1));

  isSafeT3OriginUrl = schemes: value:
    lib.isString value
    && !(builtins.hasContext value)
    && value != ""
    && builtins.stringLength value <= maxPathOrUrlBytes
    && builtins.match ".*[[:cntrl:][:space:]].*" value == null
    && hasNoControlChars value
    && !(lib.any (ch: lib.hasInfix ch value) rustWhitespaceChars)
    && (let
      scheme = lib.findFirst (s: lib.hasPrefix s value) null schemes;
      rest = lib.removePrefix scheme value;
      authority = lib.removeSuffix "/" rest;
    in
      scheme != null && isValidOriginAuthority authority);

  # Match crates/provenance-t3-enroll/src/lib.rs Access enum and field validators.
  t3AccessValues = [
    "read-only"
    "approval-required"
    "auto-accept-edits"
    "auto"
    "full-access"
  ];

  isValidT3Access = value:
    lib.isString value
    && !(builtins.hasContext value)
    && builtins.elem value t3AccessValues;

  # Match validate_text(expected, "environment id", 256): non-blank, no
  # surrounding whitespace, <= 256 bytes, no C0/C1 control chars, no context.
  isValidT3EnvironmentId = value:
    lib.isString value
    && !(builtins.hasContext value)
    && builtins.stringLength value >= 1
    && builtins.stringLength value <= 256
    && hasNoControlChars value
    && !(lib.any (ws: lib.hasPrefix ws value || lib.hasSuffix ws value) rustWhitespaceChars)
    && stripRustWhitespace value != "";

  # Match validate_ssh_field (alias, hostname, username): 1..=255 bytes, no
  # whitespace or control chars, no context.
  isValidT3SshField = value:
    lib.isString value
    && !(builtins.hasContext value)
    && builtins.stringLength value >= 1
    && builtins.stringLength value <= 255
    && hasNoControlChars value
    && builtins.match ".*[[:space:]].*" value == null
    && !(lib.any (ws: lib.hasInfix ws value) rustWhitespaceChars);

  # Match manifest user checks in validate_owner / desktop SSH fallback.
  isValidT3User = value:
    isValidT3SshField value
    && !(lib.hasPrefix "-" value)
    && !(lib.hasInfix "@" value);

  # Match validate_owner_host: 1..=255 ASCII [A-Za-z0-9._:-], no leading '-'.
  isValidT3OwnerHost = value:
    lib.isString value
    && !(builtins.hasContext value)
    && builtins.stringLength value >= 1
    && builtins.stringLength value <= 255
    && !(lib.hasPrefix "-" value)
    && builtins.match "[A-Za-z0-9._:-]+" value != null;

  validateField = pred: msg: value:
    if pred value
    then value
    else throw "oauth.mkT3EnrollmentManifest: ${msg}";

  validateOptionalField = pred: msg: value:
    if value == null
    then null
    else validateField pred msg value;

  validateOptionalPort = field: value:
    if value == null
    then null
    else if builtins.isInt value && value >= 1 && value <= 65535
    then value
    else throw "oauth.mkT3EnrollmentManifest: ${field} must be null or an integer between 1 and 65535.";

  validateT3OriginUrl = schemes: field: value:
    if isSafeT3OriginUrl schemes value
    then value
    else throw "oauth.mkT3EnrollmentManifest: ${field} must be a bare origin URL (${lib.concatStringsSep "/" schemes}) without credentials, query, fragment, path, whitespace, or Nix string context.";

  expectedT3WsBaseUrl = httpBaseUrl:
    if lib.hasPrefix "https://" httpBaseUrl
    then "wss://${lib.removePrefix "https://" httpBaseUrl}"
    else "ws://${lib.removePrefix "http://" httpBaseUrl}";

  isCanonicalT3BearerHttpUrl = value:
    isSafeT3OriginUrl ["http://" "https://"] value
    && lib.hasSuffix "/" value
    && (let
      isHttps = lib.hasPrefix "https://" value;
      scheme =
        if isHttps
        then "https://"
        else "http://";
      authority = lib.removeSuffix "/" (lib.removePrefix scheme value);
      portStr =
        if lib.hasPrefix "[" authority
        then let
          tail = builtins.elemAt (lib.splitString "]" (lib.removePrefix "[" authority)) 1;
        in
          if tail == ""
          then null
          else lib.removePrefix ":" tail
        else let
          parts = lib.splitString ":" authority;
        in
          if builtins.length parts == 1
          then null
          else builtins.elemAt parts 1;
    in
      authority
      == lib.toLower authority
      && (
        portStr
        == null
        || (
          !(lib.hasPrefix "0" portStr)
          && !(isHttps && portStr == "443")
          && !(!isHttps && portStr == "80")
        )
      ));

  isMatchingT3BearerUrls = httpBaseUrl: wsBaseUrl:
    isCanonicalT3BearerHttpUrl httpBaseUrl
    && isSafeT3OriginUrl ["ws://" "wss://"] wsBaseUrl
    && wsBaseUrl == expectedT3WsBaseUrl httpBaseUrl;

  mkT3EnrollmentManifest = {
    user,
    baseDir,
    t3 ? "t3",
    desktop ? null,
    peers ? [],
  }: {
    user = validateField isValidT3User "user must be a 1..255 character literal username without leading '-', '@', whitespace, control characters, or Nix string context." user;
    baseDir = validateRuntimeDirectory "baseDir" baseDir;
    t3 = validateCommandPath "t3" t3;
    desktop =
      if desktop == null
      then null
      else validateCommandPath "desktop" desktop;
    peers =
      map (peer: {
        environmentId = validateOptionalField isValidT3EnvironmentId "peer.environmentId must be null or a 1..256 character non-blank literal string without surrounding whitespace, control characters, or Nix string context." (peer.environmentId or null);
        access = validateField isValidT3Access "peer.access must be one of [${lib.concatStringsSep ", " t3AccessValues}] without Nix string context." peer.access;
        urls = map (validateT3OriginUrl ["http://" "https://"] "peer.urls") (peer.urls or []);
        pairingCodeFile = validateOptionalT3PrivateFile "pairingCodeFile" (peer.pairingCodeFile or null);
        owner =
          if (peer.owner or null) == null
          then null
          else {
            host = validateField isValidT3OwnerHost "owner.host must be a 1..255 character ASCII [A-Za-z0-9._:-] host or SSH alias without leading '-' or Nix string context." peer.owner.host;
            t3 = validateAbsoluteCommandPath "owner.t3" peer.owner.t3;
            baseDir = validateRuntimeDirectory "owner.baseDir" peer.owner.baseDir;
          };
        desktop =
          if (peer.desktop or null) == null
          then null
          else {
            bearer =
              if (peer.desktop.bearer or null) == null
              then null
              else let
                httpBaseUrl = validateT3OriginUrl ["http://" "https://"] "desktop.bearer.httpBaseUrl" peer.desktop.bearer.httpBaseUrl;
                wsBaseUrl = validateT3OriginUrl ["ws://" "wss://"] "desktop.bearer.wsBaseUrl" peer.desktop.bearer.wsBaseUrl;
              in
                if !isMatchingT3BearerUrls httpBaseUrl wsBaseUrl
                then throw "oauth.mkT3EnrollmentManifest: desktop.bearer.httpBaseUrl must end with '/' and desktop.bearer.wsBaseUrl must match its authority and corresponding ws/wss scheme."
                else {
                  inherit httpBaseUrl wsBaseUrl;
                  credentialFile = validateOptionalT3PrivateFile "desktop.bearer.credentialFile" (peer.desktop.bearer.credentialFile or null);
                };
            ssh =
              if (peer.desktop.ssh or null) == null
              then null
              else {
                alias = validateField isValidT3SshField "desktop.ssh.alias must be a 1..255 character literal string without whitespace, control characters, or Nix string context." peer.desktop.ssh.alias;
                hostname = validateField isValidT3SshField "desktop.ssh.hostname must be a 1..255 character literal string without whitespace, control characters, or Nix string context." peer.desktop.ssh.hostname;
                username = validateOptionalField (v: isValidT3SshField v && v == user) "desktop.ssh.username must be null or match the manifest user without whitespace, control characters, or Nix string context." (peer.desktop.ssh.username or null);
                port = validateOptionalPort "desktop.ssh.port" (peer.desktop.ssh.port or null);
                credentialFile = validateOptionalT3PrivateFile "desktop.ssh.credentialFile" (peer.desktop.ssh.credentialFile or null);
              };
          };
      })
      peers;
  };
in {
  inherit
    enrollmentIdPattern
    supportedProfiles
    t3AccessValues
    isValidEnrollmentId
    isValidProviderProfile
    isPublicRecoveryRecipient
    isAbsolutePath
    isRuntimeDirectoryPath
    isT3PrivateFilePath
    isCommandPath
    isValidT3Access
    isValidT3EnvironmentId
    isValidT3SshField
    isValidT3User
    isValidT3OwnerHost
    isSafeT3OriginUrl
    isMatchingT3BearerUrls
    unitName
    stateDirectory
    mkEnrollmentManifest
    mkEnrollmentManifestFile
    mkT3EnrollmentManifest
    ;
}
