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

  hexDigitVal = {
    "0" = 0;
    "1" = 1;
    "2" = 2;
    "3" = 3;
    "4" = 4;
    "5" = 5;
    "6" = 6;
    "7" = 7;
    "8" = 8;
    "9" = 9;
    a = 10;
    b = 11;
    c = 12;
    d = 13;
    e = 14;
    f = 15;
  };
  parseHex16 = s:
    lib.foldl' (acc: ch: acc * 16 + hexDigitVal.${ch}) 0 (lib.stringToCharacters (lib.toLower s));
  ipv4ToSegments = ip: let
    octets = map lib.toIntBase10 (lib.splitString "." ip);
  in [
    (builtins.elemAt octets 0 * 256 + builtins.elemAt octets 1)
    (builtins.elemAt octets 2 * 256 + builtins.elemAt octets 3)
  ];
  ipv6Segments = host: let
    halves = lib.splitString "::" host;
  in
    if builtins.length halves == 1
    then let
      groups = lib.splitString ":" host;
    in
      if lib.hasInfix "." (lib.last groups)
      then map parseHex16 (lib.init groups) ++ ipv4ToSegments (lib.last groups)
      else map parseHex16 groups
    else let
      leftStr = builtins.head halves;
      rightStr = builtins.elemAt halves 1;
      left =
        if leftStr == ""
        then []
        else map parseHex16 (lib.splitString ":" leftStr);
      rightRaw =
        if rightStr == ""
        then []
        else lib.splitString ":" rightStr;
      right =
        if rightRaw != [] && lib.hasInfix "." (lib.last rightRaw)
        then map parseHex16 (lib.init rightRaw) ++ ipv4ToSegments (lib.last rightRaw)
        else map parseHex16 rightRaw;
      zeros = builtins.genList (_: 0) (8 - builtins.length left - builtins.length right);
    in
      left ++ zeros ++ right;

  # Parse a validated http(s) origin matching crates/provenance-t3-enroll/src/lib.rs
  # Origin::parse(), Origin::Display, and Origin::ensure_credential_safe().
  parseT3HttpOrigin = value: let
    isHttps = lib.hasPrefix "https://" value;
    scheme =
      if isHttps
      then "https"
      else "http";
    authority = lib.removeSuffix "/" (lib.removePrefix "${scheme}://" value);
    ipv6 = lib.hasPrefix "[" authority;
    host = lib.toLower (
      if ipv6
      then builtins.head (lib.splitString "]" (lib.removePrefix "[" authority))
      else builtins.head (lib.splitString ":" authority)
    );
    rawPort =
      if ipv6
      then let
        tail = builtins.elemAt (lib.splitString "]" (lib.removePrefix "[" authority)) 1;
      in
        if tail == ""
        then null
        else lib.toIntBase10 (lib.removePrefix ":" tail)
      else let
        parts = lib.splitString ":" authority;
      in
        if builtins.length parts == 1
        then null
        else lib.toIntBase10 (builtins.elemAt parts 1);
    port =
      if (scheme == "http" && rawPort == 80) || (scheme == "https" && rawPort == 443)
      then null
      else rawPort;
    canonicalAuthority =
      (
        if ipv6
        then "[${host}]"
        else host
      )
      + lib.optionalString (port != null) ":${toString port}";
    segs =
      if ipv6
      then ipv6Segments host
      else [];
    isLoopback =
      host
      == "localhost"
      || (!ipv6 && isValidIpv4 host && lib.hasPrefix "127." host)
      || (ipv6 && segs == [0 0 0 0 0 0 0 1]);
    isTailnet =
      lib.hasSuffix ".ts.net" host
      || (ipv6 && builtins.elemAt segs 0 == 64890 && builtins.elemAt segs 1 == 4444 && builtins.elemAt segs 2 == 41440);
  in {
    inherit scheme host ipv6 port canonicalAuthority isLoopback isTailnet;
    canonicalOrigin = "${scheme}://${canonicalAuthority}";
    isCredentialSafe = isHttps || isLoopback || isTailnet;
  };

  isCredentialSafeT3Origin = value:
    isSafeT3OriginUrl ["http://" "https://"] value
    && (parseT3HttpOrigin value).isCredentialSafe;

  canonicalT3HttpOrigin = value:
    if !isSafeT3OriginUrl ["http://" "https://"] value
    then throw "oauth.canonicalT3HttpOrigin: value must be a safe bare http(s) origin URL without credentials, query, fragment, path, whitespace, or Nix string context."
    else (parseT3HttpOrigin value).canonicalOrigin;

  isMatchingT3BearerUrls = peerUrls: httpBaseUrl: wsBaseUrl:
    isCredentialSafeT3Origin httpBaseUrl
    && isSafeT3OriginUrl ["ws://" "wss://"] wsBaseUrl
    && builtins.isList peerUrls
    && lib.all isCredentialSafeT3Origin peerUrls
    && (let
      origin = parseT3HttpOrigin httpBaseUrl;
      wsScheme =
        if origin.scheme == "https"
        then "wss"
        else "ws";
      canonicalPeerOrigins = map canonicalT3HttpOrigin peerUrls;
    in
      httpBaseUrl
      == "${origin.canonicalOrigin}/"
      && wsBaseUrl == "${wsScheme}://${origin.canonicalAuthority}/"
      && builtins.elem origin.canonicalOrigin canonicalPeerOrigins);

  validateT3PeerUrls = urls:
    if !(builtins.isList urls && builtins.length urls >= 1 && builtins.length urls <= 8)
    then throw "oauth.mkT3EnrollmentManifest: peer.urls must declare between 1 and 8 origin URLs."
    else if !(lib.all isCredentialSafeT3Origin urls)
    then throw "oauth.mkT3EnrollmentManifest: peer.urls entries must be credential-safe bare origin URLs (https://, or plain http:// only on localhost/127.0.0.0/8/::1/*.ts.net/fd7a:115c:a1e0::/48) without credentials, query, fragment, path, whitespace, or Nix string context."
    else let
      canonical = map canonicalT3HttpOrigin urls;
    in
      if builtins.length canonical != builtins.length (lib.unique canonical)
      then throw "oauth.mkT3EnrollmentManifest: peer.urls must not contain duplicate canonical origins."
      else urls;

  validateStrictAttrs = label: allowed: value:
    if !(builtins.isAttrs value)
    then throw "oauth.mkT3EnrollmentManifest: ${label} must be an attribute set."
    else let
      unknown = builtins.filter (k: !(builtins.elem k allowed)) (builtins.attrNames value);
    in
      if unknown != []
      then throw "oauth.mkT3EnrollmentManifest: ${label} contains unknown field(s): ${lib.concatStringsSep ", " unknown}."
      else value;

  mkT3EnrollmentManifest = {
    user,
    baseDir,
    t3 ? "t3",
    desktop ? null,
    peers ? [],
  }: let
    validatedPeers =
      if !(builtins.isList peers)
      then throw "oauth.mkT3EnrollmentManifest: peers must be a list."
      else let
        built =
          map (rawPeer: let
            peer = validateStrictAttrs "peer" ["environmentId" "access" "urls" "owner" "pairingCodeFile" "desktop"] rawPeer;
            owner =
              if (peer.owner or null) == null
              then null
              else validateStrictAttrs "peer.owner" ["host" "t3" "baseDir"] peer.owner;
            manual = owner == null;
            environmentId = validateOptionalField isValidT3EnvironmentId "peer.environmentId must be null or a 1..256 character non-blank literal string without surrounding whitespace, control characters, or Nix string context." (peer.environmentId or null);
            urls = validateT3PeerUrls (peer.urls or []);
            pairingCodeFile = validateOptionalT3PrivateFile "pairingCodeFile" (peer.pairingCodeFile or null);
            peerDesktop =
              if (peer.desktop or null) == null
              then null
              else validateStrictAttrs "peer.desktop" ["bearer" "ssh"] peer.desktop;
            peerBearer =
              if peerDesktop == null || (peerDesktop.bearer or null) == null
              then null
              else validateStrictAttrs "peer.desktop.bearer" ["httpBaseUrl" "wsBaseUrl" "credentialFile"] peerDesktop.bearer;
            peerSsh =
              if peerDesktop == null || (peerDesktop.ssh or null) == null
              then null
              else validateStrictAttrs "peer.desktop.ssh" ["alias" "hostname" "username" "port" "credentialFile"] peerDesktop.ssh;
          in
            if manual && environmentId == null
            then throw "oauth.mkT3EnrollmentManifest: peers without an owner executor must declare environmentId."
            else if !manual && pairingCodeFile != null
            then throw "oauth.mkT3EnrollmentManifest: cannot combine an owner executor with pairingCodeFile."
            else if peerDesktop != null && desktop == null
            then throw "oauth.mkT3EnrollmentManifest: manifest desktop command is required when a peer declares desktop routes."
            else if peerDesktop != null && builtins.seq peerBearer (builtins.seq peerSsh (peerBearer == null && peerSsh == null))
            then throw "oauth.mkT3EnrollmentManifest: desktop routes must declare a bearer or SSH connection."
            else {
              inherit environmentId urls pairingCodeFile;
              access = validateField isValidT3Access "peer.access must be one of [${lib.concatStringsSep ", " t3AccessValues}] without Nix string context." peer.access;
              owner =
                if manual
                then null
                else {
                  host = validateField isValidT3OwnerHost "owner.host must be a 1..255 character ASCII [A-Za-z0-9._:-] host or SSH alias without leading '-' or Nix string context." owner.host;
                  t3 = validateAbsoluteCommandPath "owner.t3" owner.t3;
                  baseDir = validateRuntimeDirectory "owner.baseDir" owner.baseDir;
                };
              desktop =
                if peerDesktop == null
                then null
                else {
                  bearer =
                    if peerBearer == null
                    then null
                    else let
                      httpBaseUrl = peerBearer.httpBaseUrl;
                      wsBaseUrl = peerBearer.wsBaseUrl;
                      credentialFile = validateOptionalT3PrivateFile "desktop.bearer.credentialFile" (peerBearer.credentialFile or null);
                    in
                      if !isMatchingT3BearerUrls urls httpBaseUrl wsBaseUrl
                      then throw "oauth.mkT3EnrollmentManifest: desktop.bearer URLs must be canonical (lowercase host, no leading-zero or default ports, trailing '/'), credential-safe, match ws/wss authority, and match one of peer.urls."
                      else if manual && credentialFile == null
                      then throw "oauth.mkT3EnrollmentManifest: manual desktop bearer route requires credentialFile."
                      else if !manual && credentialFile != null
                      then throw "oauth.mkT3EnrollmentManifest: cannot combine an owner executor with desktop.bearer.credentialFile."
                      else {
                        inherit httpBaseUrl wsBaseUrl credentialFile;
                      };
                  ssh =
                    if peerSsh == null
                    then null
                    else let
                      credentialFile = validateOptionalT3PrivateFile "desktop.ssh.credentialFile" (peerSsh.credentialFile or null);
                    in
                      if manual && credentialFile == null
                      then throw "oauth.mkT3EnrollmentManifest: manual desktop SSH route requires credentialFile."
                      else if !manual && credentialFile != null
                      then throw "oauth.mkT3EnrollmentManifest: cannot combine an owner executor with desktop.ssh.credentialFile."
                      else {
                        alias = validateField isValidT3SshField "desktop.ssh.alias must be a 1..255 character literal string without whitespace, control characters, or Nix string context." peerSsh.alias;
                        hostname = validateField isValidT3SshField "desktop.ssh.hostname must be a 1..255 character literal string without whitespace, control characters, or Nix string context." peerSsh.hostname;
                        username = validateOptionalField (v: isValidT3SshField v && v == user) "desktop.ssh.username must be null or match the manifest user without whitespace, control characters, or Nix string context." (peerSsh.username or null);
                        port = validateOptionalPort "desktop.ssh.port" (peerSsh.port or null);
                        inherit credentialFile;
                      };
                };
            })
          peers;
        envIds = builtins.filter (id: id != null) (map (p: p.environmentId) built);
        allOrigins = lib.concatMap (p: map canonicalT3HttpOrigin p.urls) built;
      in
        if builtins.length envIds != builtins.length (lib.unique envIds)
        then throw "oauth.mkT3EnrollmentManifest: peer environmentId values must be unique."
        else if builtins.length allOrigins != builtins.length (lib.unique allOrigins)
        then throw "oauth.mkT3EnrollmentManifest: canonical peer URLs must be unique across peers."
        else built;
  in {
    user = validateField isValidT3User "user must be a 1..255 character literal username without leading '-', '@', whitespace, control characters, or Nix string context." user;
    baseDir = validateRuntimeDirectory "baseDir" baseDir;
    t3 = validateCommandPath "t3" t3;
    desktop =
      if desktop == null
      then null
      else validateCommandPath "desktop" desktop;
    peers = validatedPeers;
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
    isCredentialSafeT3Origin
    canonicalT3HttpOrigin
    isMatchingT3BearerUrls
    unitName
    stateDirectory
    mkEnrollmentManifest
    mkEnrollmentManifestFile
    mkT3EnrollmentManifest
    ;
}
