# Pure non-secret workload-token contract constructor for Paradigm 2 owned flakes.
# Declares the expected issuer, audience, principal, scopes, runtime token-file
# path, and optional read group without touching or serializing secret material.
{
  lib,
  credentials,
}: {
  name,
  issuer,
  audience,
  principal,
  scopes ? [],
  tokenFile,
  readGroup ? null,
}: let
  validAudience =
    (lib.isString audience && audience != "")
    || (lib.isList audience && audience != [] && lib.all (a: lib.isString a && a != "") audience);
in
  if !credentials.isSafeName name
  then throw "mkTokenContract: name '${toString name}' must be a non-empty safe identifier."
  else if !(lib.isString issuer && issuer != "")
  then throw "mkTokenContract: '${name}' requires a non-empty issuer string."
  else if !validAudience
  then throw "mkTokenContract: '${name}' requires a non-empty audience string or list of non-empty strings."
  else if !(lib.isString principal && principal != "")
  then throw "mkTokenContract: '${name}' requires a non-empty principal string."
  else if !(lib.isList scopes && lib.all (s: lib.isString s && s != "") scopes)
  then throw "mkTokenContract: '${name}' scopes must be a list of non-empty strings."
  else if !credentials.isLiteralRuntimePath tokenFile
  then throw "mkTokenContract: '${name}' tokenFile must be a literal absolute runtime path outside the Nix store."
  else if !(readGroup == null || credentials.isSafeName readGroup || credentials.isSafeUser readGroup)
  then throw "mkTokenContract: '${name}' readGroup must be null or a safe group name."
  else {
    schemaVersion = 1;
    inherit name issuer audience principal tokenFile readGroup;
    scopes = lib.unique scopes;
  }
