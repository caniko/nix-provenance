# NixOS module: services.provenance.externalApps.<name>
#
# The ergonomic adapter a third-party (often non-OSS, out-of-scope) flake imports
# to integrate ONE app's OIDC client + its users into either Rauthy or kanidm,
# in a single declarative block, without earning a tenant in this repo. It is a
# thin writer over the existing provisioners — it sets `services.rauthy.provision`
# / `services.kanidm.provision` values from the backend-agnostic `lib.adapter`
# primitives, and never owns a reconciler of its own.
#
# REQUIREMENTS on the consumer:
#   * rauthy backend → also import `nixosModules.rauthy` and enable
#     `services.rauthy.provision` (this module fills clients/users/groups).
#   * kanidm backend → `services.kanidm` (nixpkgs) provides the
#     `services.kanidm.provision` options this module fills.
#   * passwordInitByEmail users → the Rauthy host must have SMTP configured
#     (e.g. relaying through Stalwart) or the set-password mail is never sent;
#     acknowledge with `mailServerConfigured = true` to silence the warning.
{self}: {
  config,
  lib,
  ...
}: let
  inherit (lib) mkOption mkIf types;
  externalApp = self.lib.externalApp;

  cfg = config.services.provenance.externalApps;
  apps = lib.filterAttrs (_: a: a.enable) cfg;
  translated = externalApp.translate apps;

  # ---- user submodule (uniform across backends) ----
  userType = types.submodule {
    options = {
      present = mkOption {
        type = types.bool;
        default = true;
        description = "Whether the user should exist. Set false to delete it (honored by the backend reconciler).";
      };
      email = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Primary email. REQUIRED on the rauthy backend (Rauthy keys users by email); the primary mail address on the kanidm backend.";
      };
      displayName = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "Eric Firley";
        description = "Human display name. Split best-effort into given/family at creation only.";
      };
      manageProfile = mkOption {
        type = types.bool;
        default = true;
        description = ''
          Whether this app integration owns kanidm person profile fields such as
          displayName and mailAddresses. Set false for users already declared by
          the host identity baseline when the app only needs group membership.
        '';
      };
      credential = mkOption {
        type = types.attrs;
        example = lib.literalExpression "self.lib.adapter.passwordInitByEmail {}";
        description = ''
          The credential strategy descriptor: `adapter.kanidmLogin` (federated,
          nothing emailed) or `adapter.passwordInitByEmail { redirectUri ? null; }`
          (native Rauthy user emailed a set-password link). passwordInitByEmail is
          valid only on the rauthy backend.
        '';
      };
      roles = mkOption {
        type = types.listOf types.str;
        default = [];
        description = "Rauthy roles to assign (rauthy backend only; ignored on kanidm).";
      };
      groups = mkOption {
        type = types.listOf types.str;
        default = [];
        description = "Extra groups beyond the app's accessGroup (rauthy groups or kanidm groups per backend).";
      };
    };
  };

  appType = types.submodule ({name, ...}: {
    options = {
      enable = mkOption {
        type = types.bool;
        default = true;
        description = "Whether to provision this app.";
      };
      backend = mkOption {
        type = types.enum ["rauthy" "kanidm"];
        default = "rauthy";
        description = ''
          Where the app registers. `rauthy` federates the app with Rauthy
          (outward-facing services) — required for any passwordInitByEmail user.
          `kanidm` federates the app directly with kanidm (internal services).
        '';
      };
      displayName = mkOption {
        type = types.str;
        default = name;
        description = "Human-readable app name shown in the IdP.";
      };
      loginUrl = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "https://app.example.com/login";
        description = "App login-initiating route. Default redirect target for emailed set-password links.";
      };
      accessGroup = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "${name}-users";
        description = ''
          Group granting access to the app. On the rauthy backend it is OPTIONAL:
          when set, it is created and assigned to every one of the app's users (an
          app-wide access group); when null no group is created — leave it null
          when the app gates access itself (e.g. its own allowlist). On the kanidm
          backend a group is always required (it is the OAuth2 scopeMap target);
          null falls back to "<name>-users".
        '';
      };

      # ---- OIDC client wiring ----
      redirectUris = mkOption {
        type = types.listOf types.str;
        default = [];
        example = ["https://app.example.com/auth/callback"];
        description = "Allowed OIDC redirect URIs (rauthy client redirect_uris / kanidm originUrl).";
      };
      postLogoutRedirectUris = mkOption {
        type = types.listOf types.str;
        default = [];
        example = ["https://app.example.com/"];
        description = "Allowed Rauthy post-logout redirect URIs (rauthy backend only).";
      };
      allowedOrigins = mkOption {
        type = types.listOf types.str;
        default = [];
        example = ["https://app.example.com"];
        description = "Allowed browser/CORS origins for the Rauthy client (rauthy backend only).";
      };
      scopes = mkOption {
        type = types.listOf types.str;
        default = ["openid" "profile" "email" "groups"];
        description = "Scopes the client may request.";
      };
      confidential = mkOption {
        type = types.bool;
        default = false;
        description = "Confidential client (holds a secret). Default false — outward web apps use public PKCE so no secret is stored or synced.";
      };

      # ---- kanidm-backend extras ----
      originLanding = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "kanidm Apps-listing landing URL (kanidm backend only). Defaults to the first redirect URI.";
      };
      basicSecretFile = mkOption {
        type = types.nullOr (types.oneOf [types.path types.str]);
        default = null;
        description = "Runtime path to the OAuth2 basic secret for a confidential kanidm client. Never a Nix store path.";
      };

      # ---- users ----
      users = mkOption {
        type = types.attrsOf userType;
        default = {};
        description = "The app's users, in a uniform backend-agnostic schema.";
      };

      # ---- mail acknowledgement ----
      mailServerConfigured = mkOption {
        type = types.bool;
        default = false;
        description = ''
          Set true once the Rauthy host has an SMTP/mail server (e.g. Stalwart)
          wired to actually deliver the passwordInitByEmail set-password links.
          Purely an acknowledgement — it silences the missing-mail-server warning;
          delivery itself is Rauthy's SMTP config (out of this module's view).
        '';
      };
    };
  });
in {
  options.services.provenance.externalApps = mkOption {
    type = types.attrsOf appType;
    default = {};
    description = ''
      Third-party apps to integrate into the identity plane (kanidm or rauthy)
      without a first-class tenant. Each app declares its OIDC client + users in
      one block; the adapter writes the matching `services.<idp>.provision` values.
    '';
  };

  config = mkIf (apps != {}) {
    inherit (translated) assertions warnings;

    # ---- rauthy backend output ----
    services.rauthy.provision = mkIf (translated.rauthy != {}) {
      inherit (translated.rauthy) clients users groups;
    };

    # ---- kanidm backend output ----
    services.kanidm.provision = mkIf (translated.kanidm != {}) {
      systems.oauth2 = translated.kanidm.systems.oauth2;
      inherit (translated.kanidm) persons groups;
    };
  };
}
