# Identity and auth unit contracts for Paradigm 2 flakes: strict runtime path
# and identifier validation, unit ownership checks, combined OAuth and secret
# materialization ordering, multi-credential bindings, and public manifests.
# For a single runtime secret in a secret-manager-only flake, use
# secret-manager.lib.mkCredentialBinding. This library neither depends on
# secret-manager nor manages an age/secrets/ store.
{lib}: let
  forbiddenPathChars = [":" "%" "$" ";" "\\" "\"" "'" "*" "?" "[" "]"];
  unicodeWhitespaceChars = builtins.fromJSON ''
    ["\t","\n","\u000b","\u000c","\r"," ","\u0085","\u00a0","\u1680","\u2000","\u2001","\u2002","\u2003","\u2004","\u2005","\u2006","\u2007","\u2008","\u2009","\u200a","\u2028","\u2029","\u202f","\u205f","\u3000"]
  '';
  hasEdgeWhitespace = value:
    lib.any (ws: lib.hasPrefix ws value || lib.hasSuffix ws value) unicodeWhitespaceChars;

  isLiteralRuntimePath = value:
    lib.isString value
    && !(builtins.hasContext value)
    && !(hasEdgeWhitespace value)
    && lib.hasPrefix "/" value
    && value != "/"
    && value != "/nix/store"
    && !lib.hasPrefix "/nix/store/" value
    && value != builtins.storeDir
    && !lib.hasPrefix "${builtins.storeDir}/" value
    && !lib.hasInfix "//" value
    && !lib.hasInfix "/../" "${value}/"
    && !lib.hasInfix "/./" "${value}/"
    && builtins.match ".*[[:cntrl:]].*" value == null
    && !(lib.any (char: lib.hasInfix char value) forbiddenPathChars);

  isPublicManifestPath = value:
    (lib.isString value || builtins.isPath value || lib.isDerivation value)
    && (let
      path = toString value;
    in
      !(hasEdgeWhitespace path)
      && lib.hasPrefix "/" path
      && path != "/"
      && !lib.hasInfix "//" path
      && !lib.hasInfix "/../" "${path}/"
      && !lib.hasInfix "/./" "${path}/"
      && builtins.match ".*[[:cntrl:]].*" path == null
      && !(lib.any (char: lib.hasInfix char path) forbiddenPathChars));

  isSafeUser = value:
    lib.isString value
    && !(builtins.hasContext value)
    && builtins.match "[a-z_][a-z0-9_-]{0,31}" value != null;

  isSafeName = value:
    lib.isString value
    && !(builtins.hasContext value)
    && builtins.match "[a-zA-Z0-9][a-zA-Z0-9_.-]*" value != null
    && value != "..";

  hasService = services: name: builtins.hasAttr name services;

  asList = value:
    if value == null
    then []
    else if builtins.isList value
    then value
    else [value];

  effectiveExecEntries = value:
    lib.foldl' (
      acc: entry:
        if entry == ""
        then []
        else acc ++ [entry]
    ) [] (asList value);

  # Strict syntactic allowlist: an effective ExecStart entry must begin directly
  # with an unquoted literal absolute executable path (`/[A-Za-z0-9._+/@-]+`)
  # optionally followed by space-separated unquoted literal arguments drawn only
  # from `[A-Za-z0-9._+/@:=,-]+` (rejecting systemd prefixes, specifiers,
  # quotes, escapes, globs, shell operators/redirections/subshells, control
  # characters, and leading/trailing/non-ASCII whitespace).
  #
  # Unlike `isLiteralRuntimePath` and literal identifier validators (which reject
  # Nix string context to keep runtime secrets out of store closures),
  # `isLiteralExecEntry` is a pure boolean predicate over NixOS unit `ExecStart`
  # commands that legitimately reference Nix store executables and non-secret
  # store paths, so Nix string context is intentionally allowed.
  isLiteralExecEntry = entry:
    lib.isString entry
    && builtins.match "/[A-Za-z0-9._+/@-]+( +[A-Za-z0-9._+/@:=,-]+)*" entry != null;

  hasExecStart = services: name:
    effectiveExecEntries ((services.${name} or {}).serviceConfig.ExecStart or null) != [];

  hasLiteralExecStart = services: name: let
    raw = asList ((services.${name} or {}).serviceConfig.ExecStart or null);
    entries = effectiveExecEntries raw;
  in
    lib.all (entry: entry == "" || isLiteralExecEntry entry) raw
    && entries != [];

  resolvedUnitName = services: key: let
    svc = services.${key} or {};
  in
    svc.name or "${key}.service";

  isTemplateName = name: let
    prefix = lib.removeSuffix "@" name;
  in
    lib.isString name
    && lib.hasSuffix "@" name
    && isSafeName prefix;

  isConcreteUnitName = name:
    if !lib.isString name
    then false
    else if lib.hasInfix "@" name
    then let
      parts = lib.splitString "@" name;
      instance = builtins.elemAt parts 1;
    in
      builtins.length parts
      == 2
      && isSafeName (builtins.elemAt parts 0)
      && (isSafeName instance || isSafeUser instance)
    else isSafeName name;

  isTemplateOwned = {
    services,
    template,
    expectedUser ? "%i",
  }:
    isTemplateName template
    && resolvedUnitName services template == "${template}.service"
    && (expectedUser == "%i" || isSafeUser expectedUser)
    && hasLiteralExecStart services template
    && ((services.${template} or {}).serviceConfig.User or null) == expectedUser;

  # Verify that `unit` is a concrete literal service or template-instance name,
  # defines a strict literal unquoted ExecStart path, emits the matching
  # `<unit>.service` unit name, and explicitly pins `User` to `user` (or `%i`
  # when the unit name carries a single `@<user>` template separator).
  # Non-literal systemd ExecStart syntax (quotes, prefixes, specifiers, command
  # separators) and template-inherited ownership are intentionally refused.
  isInstanceOwned = {
    services,
    unit,
    user,
  }: let
    svcCfg = (services.${unit} or {}).serviceConfig or {};
    explicitUser = svcCfg.User or null;
  in
    isSafeUser user
    && isConcreteUnitName unit
    && resolvedUnitName services unit == "${unit}.service"
    && hasLiteralExecStart services unit
    && (
      explicitUser
      == user
      || (
        explicitUser == "%i" && lib.hasSuffix "@${user}" unit
      )
    );

  mkLoadCredential = name: path:
    if !isSafeName name
    then throw "credentials.mkLoadCredential: credential name '${toString name}' must be a safe literal identifier."
    else if !isLiteralRuntimePath path
    then throw "credentials.mkLoadCredential: path for '${name}' must be a literal absolute runtime string outside the Nix store."
    else "${name}:${path}";

  mkLoadCredentials = bindings:
    lib.mapAttrsToList mkLoadCredential bindings;

  runtimePath = unit: name:
    if !isConcreteUnitName unit
    then throw "credentials.runtimePath: unit '${toString unit}' must be a concrete literal service or template-instance name."
    else if !isSafeName name
    then throw "credentials.runtimePath: credential name '${toString name}' must be a safe literal identifier."
    else "/run/credentials/${unit}.service/${name}";

  credentialDirPath = name:
    if !isSafeName name
    then throw "credentials.credentialDirPath: credential name '${toString name}' must be a safe literal identifier."
    else "%d/${name}";

  # agenix has no `agenix.service`; secret materialization is either the
  # sysusers units below or the activation script (nothing to order against).
  materializationUnits = services:
    map (name: "${name}.service")
    (builtins.filter (hasService services) ["agenix-install-secrets" "agenix-chown"]);

  mkUnitOrdering = {
    services,
    hasRuntimeSecrets ? false,
    oauthUnit ? null,
    extraAfter ? [],
    extraWants ? [],
    extraRequires ? [],
  }: let
    mat = lib.optionals hasRuntimeSecrets (materializationUnits services);
    oauthName =
      if oauthUnit == null
      then null
      else lib.removeSuffix ".service" oauthUnit;
    oauthReady = oauthName != null && hasService services oauthName;
    oauthService = "${oauthName}.service";
  in {
    after = mat ++ lib.optional oauthReady oauthService ++ extraAfter;
    wants = lib.optional oauthReady oauthService ++ extraWants;
    requires = mat ++ extraRequires;
  };

  mkUnitBinding = {
    services,
    user ? null,
    credentials ? {},
    environment ? {},
    oauthUnit ? null,
    extraAfter ? [],
    extraWants ? [],
    extraRequires ? [],
  }: let
    hasCreds = credentials != {};
    ordering = mkUnitOrdering {
      inherit services oauthUnit extraAfter extraWants extraRequires;
      hasRuntimeSecrets = hasCreds;
    };
  in
    lib.mkMerge [
      (lib.optionalAttrs (user != null) {
        serviceConfig.User = lib.mkOptionDefault user;
      })
      (lib.optionalAttrs hasCreds {
        serviceConfig.LoadCredential = mkLoadCredentials credentials;
      })
      ordering
      (lib.optionalAttrs (environment != {}) {inherit environment;})
    ];

  isPlainJsonValue = value:
    value
    == null
    || builtins.isBool value
    || builtins.isInt value
    || builtins.isFloat value
    || (builtins.isString value && !(builtins.hasContext value))
    || (builtins.isList value && lib.all isPlainJsonValue value)
    || (
      builtins.isAttrs value
      && !(value ? outPath)
      && !(value ? __toString)
      && lib.all isPlainJsonValue (builtins.attrValues value)
    );

  # Public JSON manifest mapping logical keys to systemd credential basenames.
  # Validates that `name`, keys, and values are safe literal identifiers (never
  # runtime secret paths, Nix path literals, or Nix coercion keys `outPath`/
  # `__toString`), restricts `extra` recursively to plain JSON data without
  # string context, and prevents `extra` from overriding `schemaVersion` or
  # `credentials`.
  mkCredentialManifest = {
    pkgs,
    name,
    credentials,
    schemaVersion ? 1,
    extra ? {},
  }:
    if !(isSafeName name && !(builtins.hasContext name))
    then throw "credentials.mkCredentialManifest: manifest name '${toString name}' must be a safe literal filename."
    else if !(builtins.isInt schemaVersion && schemaVersion >= 1)
    then throw "credentials.mkCredentialManifest: schemaVersion must be a positive integer."
    else if !(builtins.isAttrs credentials && !(credentials ? outPath) && !(credentials ? __toString) && lib.all isSafeName (builtins.attrNames credentials) && lib.all (v: isSafeName v && !(builtins.hasContext v)) (builtins.attrValues credentials))
    then throw "credentials.mkCredentialManifest: credentials must map safe non-coercion names to literal safe credential basenames (never paths or secrets)."
    else if !(builtins.isAttrs extra && !(extra ? schemaVersion) && !(extra ? credentials) && isPlainJsonValue extra)
    then throw "credentials.mkCredentialManifest: extra must be plain JSON attrset data without paths, string context, Nix coercion keys (outPath/__toString), or reserved schemaVersion/credentials fields."
    else pkgs.writeText name (builtins.toJSON (extra // {inherit schemaVersion credentials;}));
in {
  inherit
    isLiteralRuntimePath
    isPublicManifestPath
    isSafeUser
    isSafeName
    hasService
    hasExecStart
    isLiteralExecEntry
    isTemplateOwned
    isInstanceOwned
    mkLoadCredential
    mkLoadCredentials
    runtimePath
    credentialDirPath
    materializationUnits
    mkUnitOrdering
    mkUnitBinding
    mkCredentialManifest
    ;
}
