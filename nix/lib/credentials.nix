# Pure-Nix helpers for systemd LoadCredential bindings, unit ownership checks,
# runtime secret-path validation, and non-secret credential manifests.
# Intended for Paradigm 2 owned flakes that bind credentials directly inside
# their own NixOS modules.
{lib}: let
  isLiteralRuntimePath = value:
    lib.isString value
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
    && !(lib.any (char: lib.hasInfix char value) [":" "%" "\\"]);

  isPublicManifestPath = value: let
    path = toString value;
  in
    lib.hasPrefix "/" path
    && path != "/"
    && !lib.hasInfix "//" path
    && !lib.hasInfix "/../" "${path}/"
    && !lib.hasInfix "/./" "${path}/"
    && builtins.match ".*[[:cntrl:]].*" path == null
    && !(lib.any (char: lib.hasInfix char path) [":" "%" "\\"]);

  isSafeUser = value:
    lib.isString value
    && builtins.match "[a-z_][a-z0-9_-]{0,31}" value != null;

  isSafeName = value:
    lib.isString value
    && builtins.match "[a-zA-Z0-9][a-zA-Z0-9_.-]*" value != null
    && value != "..";

  hasService = services: name: builtins.hasAttr name services;

  hasExecStart = services: name:
    ((services.${name} or {}).serviceConfig.ExecStart or null) != null;

  isTemplateOwned = {
    services,
    template,
    expectedUser ? "%i",
  }:
    hasExecStart services template
    && ((services.${template} or {}).serviceConfig.User or null) == expectedUser;

  isInstanceOwned = {
    services,
    unit,
    user,
  }: let
    svc = services.${unit} or {};
    svcCfg = svc.serviceConfig or {};
    hasExplicitUser = (svcCfg ? User) && svcCfg.User != null;
    explicitUser = svcCfg.User;
    instanceMatchesUser = lib.hasSuffix "@${user}" unit;
    matchingTemplate =
      if instanceMatchesUser
      then lib.removeSuffix user unit
      else null;
    isDropin = (svc.overrideStrategy or null) == "asDropin";
  in
    hasExecStart services unit
    && (
      if hasExplicitUser
      then explicitUser == user || (explicitUser == "%i" && instanceMatchesUser)
      else
        isDropin
        && matchingTemplate
        != null
        && isTemplateOwned {
          inherit services;
          template = matchingTemplate;
          expectedUser = "%i";
        }
    );

  mkLoadCredential = name: path: "${name}:${path}";

  mkLoadCredentials = bindings:
    lib.mapAttrsToList mkLoadCredential bindings;

  runtimePath = unit: name: "/run/credentials/${unit}.service/${name}";

  credentialDirPath = name: "%d/${name}";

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
      (lib.optionalAttrs hasCreds {
        serviceConfig.LoadCredential = mkLoadCredentials credentials;
      })
      ordering
      (lib.optionalAttrs (environment != {}) {inherit environment;})
    ];

  # Public JSON manifest mapping logical keys to systemd credential basenames.
  # Callers must pass only credential names (never runtime secret paths or values).
  mkCredentialManifest = {
    pkgs,
    name,
    credentials,
    schemaVersion ? 1,
    extra ? {},
  }:
    pkgs.writeText name (builtins.toJSON ({inherit schemaVersion credentials;} // extra));
in {
  inherit
    isLiteralRuntimePath
    isPublicManifestPath
    isSafeUser
    isSafeName
    hasService
    hasExecStart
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
