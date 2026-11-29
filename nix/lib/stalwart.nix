{
  lib,
  credentials ? import ./credentials.nix {inherit lib;},
}: let
  # 0.16 registry SET fields serialise as objects `{ "<value>" = true; }`, not JSON
  # arrays (verified against the 0.16.7 binary in phase 06; arrays are rejected).
  toSet = xs: lib.genAttrs xs (_: true);
  credentialPath = name: credentials.runtimePath "stalwart" name;
  mkBindSecretFile = filePath: {
    "@type" = "File";
    inherit filePath;
  };
  # Store-rendered OidcProvider plans must never embed inline secret values,
  # unexpected extra fields, Nix string context, or Nix store paths; accept
  # only exact File (literal runtime path) or exact EnvironmentVariable (safe
  # variable name).
  isValidProviderSecretKey = key:
    builtins.isAttrs key
    && (
      (
        builtins.attrNames key
        == ["@type" "filePath"]
        && key."@type" == "File"
        && !(builtins.hasContext key."@type")
        && credentials.isLiteralRuntimePath key.filePath
      )
      || (
        builtins.attrNames key
        == ["@type" "variableName"]
        && key."@type" == "EnvironmentVariable"
        && !(builtins.hasContext key."@type")
        && lib.isString key.variableName
        && !(builtins.hasContext key.variableName)
        && builtins.match "[A-Za-z_][A-Za-z0-9_]*" key.variableName != null
      )
    );
  # Exact Unicode White_Space code points matching Rust str::trim().
  rustWhitespaceChars = builtins.fromJSON ''
    ["\t","\n","\u000b","\u000c","\r"," ","\u0085","\u00a0","\u1680","\u2000","\u2001","\u2002","\u2003","\u2004","\u2005","\u2006","\u2007","\u2008","\u2009","\u200a","\u2028","\u2029","\u202f","\u205f","\u3000"]
  '';
  trimRustStart = value: let
    matched = lib.findFirst (ws: lib.hasPrefix ws value) null rustWhitespaceChars;
  in
    if matched == null
    then value
    else trimRustStart (lib.removePrefix matched value);
  trimRustEnd = value: let
    matched = lib.findFirst (ws: lib.hasSuffix ws value) null rustWhitespaceChars;
  in
    if matched == null
    then value
    else trimRustEnd (lib.removeSuffix matched value);
  trimRustWhitespace = value: trimRustEnd (trimRustStart value);
  stripRustWhitespace = value:
    lib.replaceStrings rustWhitespaceChars (map (_: "") rustWhitespaceChars) value;
  isNonEmptyText = value:
    lib.isString value
    && !(builtins.hasContext value)
    && builtins.match ".*[[:cntrl:]].*" value == null
    && value == trimRustWhitespace value
    && stripRustWhitespace value != "";
in {
  inherit credentialPath mkBindSecretFile isValidProviderSecretKey isNonEmptyText trimRustWhitespace;

  mkCredentialSecret = name: mkBindSecretFile (credentialPath name);

  mkBindSecretEnv = variableName: {
    "@type" = "EnvironmentVariable";
    inherit variableName;
  };

  mkBindSecretValue = secret: {
    "@type" = "Value";
    inherit secret;
  };

  # Emit the Stalwart 0.16.7 LDAP Directory registry object shape verified in
  # crates/registry/src/schema/structs.rs (LdapDirectory / SecretText) and
  # crates/registry/src/schema/structs_impl.rs (defaults). Phase 02 also proved
  # registry secrets use native File/EnvironmentVariable/Value variants.
  #
  # Kanidm's LDAP gateway only returns persons carrying the POSIX extension
  # (uidNumber/gidNumber/loginShell/homeDirectory). Persons without posix attrs
  # are invisible over LDAP and mail delivery to them fails.
  kanidmLdapDirectory = {
    url,
    baseDn,
    bindSecret,
    bindDn ? "dn=token",
    bindAuthentication ? true,
    # `description` is a required-non-empty field on the 0.16 LdapDirectory
    # (struct-level validate() flags an empty one); always emit a value.
    description ? "kanidm LDAP directory",
    # `classAttr` is the object-class attribute used ONLY in the search FILTER
    # strings below (kanidm exposes a native `class` attribute). It is distinct
    # from the registry `attrClass` field (next), which Stalwart reads to detect
    # group entries (is_group). They are independent on purpose so the filter and
    # the attribute mapping can be tuned separately.
    classAttr ? "class",
    # `attrClass` = the 0.16 registry attribute-mapping SET for the object class.
    # Default matches the schema default; set to ["class"] to mirror kanidm.
    attrClass ? ["objectClass"],
    filterLogin ? "(&(${classAttr}=person)(|(name=?)(spn=?)(mail=?)))",
    filterMailbox ? "(&(${classAttr}=person)(mail=?))",
    attrEmail ? ["mail"],
    attrEmailAlias ? [],
    attrDescription ? ["displayName"],
    useTls ? false,
    allowInvalidCerts ? false,
  }: {
    # The 0.16 Directory variant discriminator is "Ldap" (capitalised); lowercase
    # "ldap" is rejected by `stalwart-cli apply` with
    # `invalidPatch | Missing or invalid '@type'` (verified vs v0.16.7 source:
    # `enum Directory { Ldap }` has no serde rename_all → variant name verbatim).
    "@type" = "Ldap";
    inherit
      url
      baseDn
      bindDn
      bindSecret
      bindAuthentication
      description
      filterLogin
      filterMailbox
      useTls
      allowInvalidCerts
      ;
    # attr* are 0.16 SET fields → objects {value:true}, not arrays
    # (crates/registry/src/types/map.rs rejects arrays).
    attrClass = toSet attrClass;
    attrEmail = toSet attrEmail;
    attrEmailAlias = toSet attrEmailAlias;
    attrDescription = toSet attrDescription;
  };

  # Emit the read-only kanidm service-account fragment Stalwart binds as. The
  # tokenFile path must hold a kanidm service-account API token generated for
  # this account. It is consumed by the caller's kanidm-provision schema mapping
  # or fallback workflow and must resolve at runtime, not into the Nix store.
  kanidmLdapServiceAccount = {
    name ? "stalwart-ldap",
    displayName ? "Stalwart LDAP bind",
    readGroup,
    tokenFile,
  }: {
    inherit
      name
      displayName
      readGroup
      tokenFile
      ;
  };

  # Emit a Stalwart 0.16 OIDC Directory registry object (`@type = "Oidc"`).
  # `requireScopes` is encoded as a 0.16 SET object (`{ "<scope>" = true; }`).
  # `requireAudience` is required so Stalwart never silently falls back to its
  # built-in `"stalwart"` default or retains a stale audience on update.
  oidcDirectory = {
    issuerUrl,
    requireAudience,
    description ? "OIDC directory",
    requireScopes ? ["openid" "email"],
    claimUsername ? "email",
    claimName ? "name",
    claimGroups ? null,
  }:
    if !isNonEmptyText issuerUrl
    then throw "stalwart.oidcDirectory: issuerUrl must be a non-empty string."
    else if !isNonEmptyText description
    then throw "stalwart.oidcDirectory: description must be a non-empty string."
    else if !isNonEmptyText requireAudience
    then throw "stalwart.oidcDirectory: requireAudience must be a non-empty string."
    else if !isNonEmptyText claimUsername
    then throw "stalwart.oidcDirectory: claimUsername must be a non-empty string."
    else if claimName != null && !isNonEmptyText claimName
    then throw "stalwart.oidcDirectory: claimName must be null or a non-empty string."
    else if claimGroups != null && !isNonEmptyText claimGroups
    then throw "stalwart.oidcDirectory: claimGroups must be null or a non-empty string."
    else if !(builtins.isList requireScopes && lib.all isNonEmptyText requireScopes)
    then throw "stalwart.oidcDirectory: requireScopes must be a list of non-empty strings."
    else {
      "@type" = "Oidc";
      inherit
        description
        issuerUrl
        requireAudience
        claimUsername
        claimName
        claimGroups
        ;
      requireScopes = toSet requireScopes;
    };

  # Emit a Stalwart 0.16 OidcProvider registry update value. `encryptionKey`
  # must be a non-inline Stalwart SecretKey reference (File with a literal
  # runtime filePath outside the Nix store, or EnvironmentVariable with a valid
  # variableName) so store-rendered apply plans never contain inline secrets.
  oidcProvider = {
    encryptionKey,
    anonymousClientRegistration ? false,
    requireClientRegistration ? true,
  }:
    if !isValidProviderSecretKey encryptionKey
    then throw "stalwart.oidcProvider: encryptionKey must be a non-inline Stalwart SecretKey reference (File with literal runtime filePath, or EnvironmentVariable with valid variableName)."
    else if !builtins.isBool anonymousClientRegistration
    then throw "stalwart.oidcProvider: anonymousClientRegistration must be a boolean."
    else if !builtins.isBool requireClientRegistration
    then throw "stalwart.oidcProvider: requireClientRegistration must be a boolean."
    else {
      inherit anonymousClientRegistration requireClientRegistration encryptionKey;
    };

  # Emit a Domain.dkimManagement block for the registry apply format.
  # When set on a Domain along with dnsManagement=Automatic and
  # certificateManagement=Automatic, stalwart auto-generates and rotates
  # DKIM keys (publishing the public half to DNS via the DnsServer).
  #
  # Selectors follow the template; do not depend on the template-produced
  # name staying stable across restarts — it is a regeneration gate, not a
  # permanent identity.  The DNS TXT records must carry whichever selectors
  # stalwart actually created.
  mkDkimManagement = {
    algorithms ? ["Dkim1Ed25519Sha256" "Dkim1RsaSha256"],
    selectorTemplate ? "v<version>-<type>-<date>",
    # Stalwart's JSON/JMAP Duration fields are encoded as milliseconds.  The
    # CLI accepts human-readable values, but apply plans must use the numeric
    # wire representation or updates fail with `Invalid path for Duration`.
    rotateAfter ? 90 * 24 * 60 * 60 * 1000,
    retireAfter ? 7 * 24 * 60 * 60 * 1000,
    deleteAfter ? 30 * 24 * 60 * 60 * 1000,
  }: {
    "@type" = "Automatic";
    algorithms = toSet algorithms;
    inherit selectorTemplate rotateAfter retireAfter deleteAfter;
  };
}
