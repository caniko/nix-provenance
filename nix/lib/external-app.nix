# Pure-Nix translation of externalApp specs into Rauthy and Kanidm provision
# attrsets, assertions, and warnings. Shared by `nixosModules.externalApp` and
# Paradigm 2 owned flakes that compose their own IdP client/user wiring.
{
  lib,
  adapter,
  credentials,
}: let
  defaultScopes = ["openid" "profile" "email" "groups"];
  validBackends = ["rauthy" "kanidm"];

  enabledApps = apps:
    lib.filterAttrs (_: a: a.enable or true) apps;

  validateBackends = apps:
    lib.mapAttrs (n: a: let
      backend = a.backend or "rauthy";
    in
      if builtins.elem backend validBackends
      then a
      else throw "externalApp.${n}: unknown backend '${toString backend}' (expected \"rauthy\" or \"kanidm\").")
    apps;

  validatedEnabledApps = apps: validateBackends (enabledApps apps);

  # kanidm always needs a scopeMap target group; fall back to "<name>-users".
  kanidmGroupOf = name: app:
    if (app.accessGroup or null) != null
    then app.accessGroup
    else "${name}-users";

  mkRauthyClient = name: app: let
    scopes = app.scopes or defaultScopes;
  in {
    name = app.displayName or name;
    confidential = app.confidential or false;
    enablePkce = app.enablePkce or true;
    redirectUris = app.redirectUris or [];
    postLogoutRedirectUris = app.postLogoutRedirectUris or [];
    allowedOrigins = app.allowedOrigins or [];
    inherit scopes;
    defaultScopes = app.defaultScopes or scopes;
  };

  # kanidm originLanding is a required string upstream; only forward it when the
  # consumer set it, otherwise let lib.adapter default it to the first redirect.
  mkKanidmClient = name: app: let
    basicSecretFile = app.basicSecretFile or null;
  in
    if basicSecretFile != null && !credentials.isLiteralRuntimePath basicSecretFile
    then throw "externalApp.${name}: basicSecretFile must be a literal absolute runtime path string outside the Nix store."
    else
      adapter.kanidmOAuth2System ({
          displayName = app.displayName or name;
          originUrl = app.redirectUris or [];
          group = kanidmGroupOf name app;
          public = !(app.confidential or false);
          inherit basicSecretFile;
          scopes = app.scopes or defaultScopes;
        }
        // lib.optionalAttrs ((app.originLanding or null) != null) {
          inherit (app) originLanding;
        });

  invalidPasswordFileUsers = users:
    builtins.attrNames (lib.filterAttrs (
        _: u: let
          cred = u.credential or {};
        in
          adapter.isPasswordFromFile cred && !(credentials.isLiteralRuntimePath (cred.passwordFile or null))
      )
      users);

  mkRauthyApp = name: app: let
    users = app.users or {};
    badUsers = invalidPasswordFileUsers users;
    accessGroup = app.accessGroup or null;
    groupNames = lib.unique ((lib.optional (accessGroup != null) accessGroup) ++ adapter.rauthyGroupsOf users);
  in
    if badUsers != []
    then throw "externalApp.${name}: passwordFromFile.passwordFile for user(s) [${lib.concatStringsSep ", " badUsers}] must be a literal absolute runtime path string outside the Nix store."
    else {
      clients.${name} = mkRauthyClient name app;
      users = adapter.rauthyUsers {
        inherit users;
        loginUrl = app.loginUrl or null;
        commonGroups = lib.optional (accessGroup != null) accessGroup;
      };
      groups = lib.genAttrs groupNames (_: {});
    };

  mkRauthyProvision = apps: let
    rauthyApps = lib.filterAttrs (_: a: (a.backend or "rauthy") == "rauthy") (validatedEnabledApps apps);
    perApp = lib.mapAttrs mkRauthyApp rauthyApps;
    frags = lib.attrValues perApp;
  in {
    clients = lib.mapAttrs (n: frag: frag.clients.${n}) perApp;
    # Merge all rauthy apps' users (keyed by email). Distinct apps keying the
    # same email is a real conflict (loud Nix merge error) — intentional.
    users = lib.mkMerge (map (frag: frag.users) frags);
    groups = lib.foldl' (acc: frag: acc // frag.groups) {} frags;
  };

  mkKanidmApp = name: app: let
    users = app.users or {};
    accessGroup = kanidmGroupOf name app;
    groupNames = lib.unique ([accessGroup] ++ adapter.rauthyGroupsOf users);
    unmanagedMembersFor = group:
      lib.attrNames (lib.filterAttrs (_: u:
          !(u.manageProfile or true)
          && (u.present or true)
          && builtins.elem group ([accessGroup] ++ (u.groups or [])))
        users);
  in {
    systems.oauth2.${name} = mkKanidmClient name app;
    persons = adapter.kanidmPersons {
      inherit users;
      group = accessGroup;
    };
    groups = lib.genAttrs groupNames (group: {
      members = unmanagedMembersFor group;
    });
  };

  mkKanidmProvision = apps: let
    kanidmApps = lib.filterAttrs (_: a: (a.backend or "rauthy") == "kanidm") (validatedEnabledApps apps);
    perApp = lib.mapAttrs mkKanidmApp kanidmApps;
    frags = lib.attrValues perApp;
    groupNames = lib.unique (lib.concatMap (frag: builtins.attrNames frag.groups) frags);
  in {
    systems.oauth2 = lib.mapAttrs (n: frag: frag.systems.oauth2.${n}) perApp;
    persons = lib.mkMerge (map (frag: frag.persons) frags);
    # Profile-owned users derive membership from persons. Existing host-owned
    # users are attached directly so the app never emits an incomplete person.
    groups = lib.genAttrs groupNames (group: {
      members = lib.mkAfter (lib.unique (lib.concatMap (frag: (frag.groups.${group} or {}).members or []) frags));
    });
  };

  mkAssertions = apps: let
    active = enabledApps apps;
    rauthyApps = lib.filterAttrs (_: a: (a.backend or "rauthy") == "rauthy") active;
    kanidmApps = lib.filterAttrs (_: a: (a.backend or "rauthy") == "kanidm") active;
  in
    lib.mapAttrsToList (n: a: {
      assertion = builtins.elem (a.backend or "rauthy") validBackends;
      message = "services.provenance.externalApps.${n}: unknown backend '${toString (a.backend or "")}' (expected \"rauthy\" or \"kanidm\").";
    })
    active
    ++ lib.mapAttrsToList (n: a: {
      assertion = (a.backend or "rauthy") == "rauthy" || !(adapter.anyEmailed (a.users or {}));
      message = "services.provenance.externalApps.${n}: passwordInitByEmail users require backend = \"rauthy\" (kanidm has no emailed set-password flow). Either move the app to rauthy or give those users adapter.kanidmLogin.";
    })
    active
    ++ lib.mapAttrsToList (n: a: {
      assertion = (a.redirectUris or []) != [];
      message = "services.provenance.externalApps.${n}: redirectUris must be set (the OIDC callback / kanidm originUrl).";
    })
    active
    ++ lib.mapAttrsToList (n: a: {
      assertion = invalidPasswordFileUsers (a.users or {}) == [];
      message = "services.provenance.externalApps.${n}: passwordFromFile.passwordFile must be a literal absolute runtime path string outside the Nix store.";
    })
    rauthyApps
    ++ lib.mapAttrsToList (n: a: {
      assertion = !((a.backend or "rauthy") == "kanidm" && (a.confidential or false) && (a.basicSecretFile or null) == null);
      message = "services.provenance.externalApps.${n}: a confidential kanidm client needs basicSecretFile (a runtime path, never a Nix store path).";
    })
    kanidmApps
    ++ lib.mapAttrsToList (n: a: {
      assertion = (a.basicSecretFile or null) == null || credentials.isLiteralRuntimePath a.basicSecretFile;
      message = "services.provenance.externalApps.${n}: basicSecretFile must be a literal absolute runtime path string outside the Nix store.";
    })
    kanidmApps;

  mkWarnings = apps: let
    active = enabledApps apps;
    rauthyApps = lib.filterAttrs (_: a: (a.backend or "rauthy") == "rauthy") active;
  in
    lib.mapAttrsToList (
      n: _: "services.provenance.externalApps.${n}: has passwordInitByEmail users — the Rauthy host needs SMTP (e.g. relaying through Stalwart) to deliver the set-password links. Set mailServerConfigured = true once that is wired to silence this warning."
    ) (lib.filterAttrs (_: a: adapter.anyEmailed (a.users or {}) && !(a.mailServerConfigured or false)) rauthyApps);

  translate = apps: let
    active = validatedEnabledApps apps;
    rauthyApps = lib.filterAttrs (_: a: (a.backend or "rauthy") == "rauthy") active;
    kanidmApps = lib.filterAttrs (_: a: (a.backend or "rauthy") == "kanidm") active;
  in {
    assertions = mkAssertions active;
    warnings = mkWarnings active;
    rauthy =
      if rauthyApps == {}
      then {}
      else mkRauthyProvision rauthyApps;
    kanidm =
      if kanidmApps == {}
      then {}
      else mkKanidmProvision kanidmApps;
  };
in {
  inherit
    kanidmGroupOf
    mkRauthyClient
    mkKanidmClient
    mkRauthyApp
    mkKanidmApp
    mkRauthyProvision
    mkKanidmProvision
    mkAssertions
    mkWarnings
    translate
    ;
}
