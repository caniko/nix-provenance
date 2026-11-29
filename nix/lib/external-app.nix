# Pure-Nix translation of externalApp specs into Rauthy and Kanidm provision
# attrsets, assertions, and warnings. Shared by `nixosModules.externalApp` and
# Paradigm 2 owned flakes that compose their own IdP client/user wiring.
{
  lib,
  adapter,
}: let
  defaultScopes = ["openid" "profile" "email" "groups"];

  enabledApps = apps:
    lib.filterAttrs (_: a: a.enable or true) apps;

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
  mkKanidmClient = name: app:
    adapter.kanidmOAuth2System ({
        displayName = app.displayName or name;
        originUrl = app.redirectUris or [];
        group = kanidmGroupOf name app;
        public = !(app.confidential or false);
        basicSecretFile = app.basicSecretFile or null;
        scopes = app.scopes or defaultScopes;
      }
      // lib.optionalAttrs ((app.originLanding or null) != null) {
        inherit (app) originLanding;
      });

  mkRauthyApp = name: app: let
    users = app.users or {};
    accessGroup = app.accessGroup or null;
    groupNames = lib.unique ((lib.optional (accessGroup != null) accessGroup) ++ adapter.rauthyGroupsOf users);
  in {
    clients.${name} = mkRauthyClient name app;
    users = adapter.rauthyUsers {
      inherit users;
      loginUrl = app.loginUrl or null;
      commonGroups = lib.optional (accessGroup != null) accessGroup;
    };
    groups = lib.genAttrs groupNames (_: {});
  };

  mkRauthyProvision = apps: let
    rauthyApps = lib.filterAttrs (_: a: (a.backend or "rauthy") == "rauthy") (enabledApps apps);
  in {
    clients = lib.mapAttrs mkRauthyClient rauthyApps;
    # Merge all rauthy apps' users (keyed by email). Distinct apps keying the
    # same email is a real conflict (loud Nix merge error) — intentional.
    users = lib.mkMerge (lib.mapAttrsToList (
        _: a:
          adapter.rauthyUsers {
            users = a.users or {};
            loginUrl = a.loginUrl or null;
            commonGroups = lib.optional ((a.accessGroup or null) != null) a.accessGroup;
          }
      )
      rauthyApps);
    groups = lib.genAttrs (lib.unique (lib.concatMap (
        a:
          (lib.optional ((a.accessGroup or null) != null) a.accessGroup)
          ++ adapter.rauthyGroupsOf (a.users or {})
      )
      (lib.attrValues rauthyApps))) (_: {});
  };

  kanidmGroupNamesOf = kanidmApps:
    lib.unique (lib.concatMap (
        n: lib.singleton (kanidmGroupOf n kanidmApps.${n}) ++ adapter.rauthyGroupsOf (kanidmApps.${n}.users or {})
      )
      (lib.attrNames kanidmApps));

  unmanagedMembersFor = kanidmApps: group:
    lib.unique (lib.concatMap (
        n: let
          a = kanidmApps.${n};
        in
          lib.attrNames (lib.filterAttrs (_: u:
            !(u.manageProfile or true)
            && (u.present or true)
            && builtins.elem group ([(kanidmGroupOf n a)] ++ (u.groups or [])))
          (a.users or {}))
      )
      (lib.attrNames kanidmApps));

  mkKanidmApp = name: app: let
    single = {${name} = app // {backend = "kanidm";};};
    groupNames = kanidmGroupNamesOf single;
  in {
    systems.oauth2.${name} = mkKanidmClient name app;
    persons = adapter.kanidmPersons {
      users = app.users or {};
      group = kanidmGroupOf name app;
    };
    groups = lib.genAttrs groupNames (group: {
      members = unmanagedMembersFor single group;
    });
  };

  mkKanidmProvision = apps: let
    kanidmApps = lib.filterAttrs (_: a: (a.backend or "rauthy") == "kanidm") (enabledApps apps);
    groupNames = kanidmGroupNamesOf kanidmApps;
  in {
    systems.oauth2 = lib.mapAttrs mkKanidmClient kanidmApps;
    persons = lib.mkMerge (lib.mapAttrsToList (
        n: a:
          adapter.kanidmPersons {
            users = a.users or {};
            group = kanidmGroupOf n a;
          }
      )
      kanidmApps);
    # Profile-owned users derive membership from persons. Existing host-owned
    # users are attached directly so the app never emits an incomplete person.
    groups = lib.genAttrs groupNames (group: {
      members = lib.mkAfter (unmanagedMembersFor kanidmApps group);
    });
  };

  mkAssertions = apps: let
    active = enabledApps apps;
    kanidmApps = lib.filterAttrs (_: a: (a.backend or "rauthy") == "kanidm") active;
  in
    lib.mapAttrsToList (n: a: {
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
      assertion = !((a.backend or "rauthy") == "kanidm" && (a.confidential or false) && (a.basicSecretFile or null) == null);
      message = "services.provenance.externalApps.${n}: a confidential kanidm client needs basicSecretFile (a runtime path, never a Nix store path).";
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
    active = enabledApps apps;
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
