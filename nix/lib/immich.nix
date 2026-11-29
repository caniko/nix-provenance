{lib}: let
  provisionTokenPatch = ../../crates/immich-provision/patches/immich/0001-add-trusted-local-provision-token.patch;
  provisionTokenPatches = {
    v3_1 = provisionTokenPatch;
    v3_2 = ../../crates/immich-provision/patches/immich/0001-add-trusted-local-provision-token-3.2.patch;
  };
  provisionTokenPatchFor = version:
    if lib.versionAtLeast version "3.2.0"
    then provisionTokenPatches.v3_2
    else provisionTokenPatches.v3_1;
in {
  inherit provisionTokenPatch provisionTokenPatches provisionTokenPatchFor;

  # Override an Immich package derivation to include the matching
  # trusted-local-provision-token patch for its upstream version.
  patchPackage = immich:
    immich.overrideAttrs (old: {
      patches =
        (old.patches or [])
        ++ [(provisionTokenPatchFor (old.version or immich.version))];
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
