{lib}: let
  provisionTokenPatch = ../../crates/immich-provision/patches/immich/0001-add-trusted-local-provision-token.patch;
  provisionTokenPatches = {
    legacy = provisionTokenPatch;
    esm = ../../crates/immich-provision/patches/immich/0001-add-trusted-local-provision-token-3.3.patch;
  };
  # Immich 3.3.0 switched server imports to NodeNext `.js` specifiers;
  # 3.1.x and 3.2.x keep extensionless imports.
  provisionTokenPatchFor = version:
    if lib.versionAtLeast version "3.3.0"
    then provisionTokenPatches.esm
    else provisionTokenPatches.legacy;
in {
  inherit provisionTokenPatch provisionTokenPatches provisionTokenPatchFor;

  # Override an Immich package derivation to include the matching
  # trusted-local-provision-token patch for its final upstream version.
  patchPackage = immich:
    immich.overrideAttrs (finalAttrs: prevAttrs: let
      prevPatches =
        if (prevAttrs.patches or null) == null
        then []
        else prevAttrs.patches;
    in {
      patches =
        prevPatches
        ++ [(provisionTokenPatchFor (finalAttrs.version or prevAttrs.version or immich.version))];
    });

  usersFromKanidmPersons = {
    persons,
    group ? "immich-users",
    adminUsers ? [],
    storageLabelFrom ? "username",
    defaultQuotaSizeInBytes ? null,
    shouldChangePassword ? false,
  }:
    lib.mapAttrs' (
      username: person: let
        groups = person.groups or [];
        emails = person.mailAddresses or [];
        primaryEmail =
          if emails == []
          then throw "usersFromKanidmPersons: kanidm person '${username}' has no mailAddresses"
          else lib.head emails;
        storageLabel =
          if storageLabelFrom == "username"
          then username
          else if storageLabelFrom == "none"
          then null
          else throw "usersFromKanidmPersons: storageLabelFrom must be 'username' or 'none'";
      in
        lib.nameValuePair username (lib.filterAttrs (_: value: value != null) {
          email = primaryEmail;
          name = person.displayName or username;
          isAdmin = lib.elem username adminUsers;
          inherit storageLabel shouldChangePassword;
          quotaSizeInBytes = defaultQuotaSizeInBytes;
        })
    )
    (lib.filterAttrs (_: person: lib.elem group (person.groups or [])) persons);

  kanidmOAuth2System = {
    originUrl,
    basicSecretFile,
    originLanding ? originUrl,
    group ? "immich-users",
    displayName ? "Immich",
    preferShortUsername ? true,
    scopes ? ["openid" "profile" "email"],
  }: {
    inherit displayName originUrl originLanding basicSecretFile preferShortUsername;
    public = false;
    scopeMaps.${group} = scopes;
  };
}
