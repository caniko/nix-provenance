# Assembles the flake `lib` output. The two `usersFromKanidmPersons` have
# OPPOSITE semantics (immich `group` FILTERS kanidm persons and keys by username;
# rauthy `groups` are APPLIED as rauthy-side groups and keys by email), so they
# are kept as two distinct namespaced functions — never merged behind a switch.
{
  lib,
  self,
}: let
  immich = import ./immich.nix {inherit lib;};
  rauthy = import ./rauthy.nix {inherit lib;};
  vikunja = import ./vikunja.nix {inherit lib self;};
  forgejo = import ./forgejo.nix {inherit lib;};
  stalwart = import ./stalwart.nix {inherit lib credentials;};
  adapter = import ./adapter.nix {inherit lib;};
  passwords = import ./passwords.nix {inherit lib;};
  caddy = import ./caddy.nix {inherit lib;};
  ntfy = import ./ntfy.nix {inherit lib;};
  credentials = import ./credentials.nix {inherit lib;};
  externalApp = import ./external-app.nix {inherit lib adapter credentials;};
  oauth = import ./oauth.nix {inherit lib credentials;};
  mkTokenContract = import ./token-contract.nix {inherit lib credentials;};
in {
  inherit
    immich
    rauthy
    vikunja
    forgejo
    stalwart
    adapter
    passwords
    caddy
    ntfy
    credentials
    externalApp
    oauth
    mkTokenContract
    ;

  # Back-compat alias retained ONLY during the canix migration: the live consumer
  # historically called `lib.usersFromKanidmPersons` on the rauthy-provision
  # flake. Dropped once canix moves to `lib.rauthy.usersFromKanidmPersons`.
  inherit (rauthy) usersFromKanidmPersons;
}
