# Introduction

`nix-provenance` is a DRY monorepo of declarative identity and OIDC
provisioners plus their NixOS modules.

Credentials are intentionally explicit. Internal users authenticate through
Kanidm, while external users can be initialized through Rauthy's emailed
set-password flow or through runtime password files. Service-side provisioners
may manage platform-local passwords only via agenix-style password-file
references loaded with systemd credentials; plaintext passwords never enter
Nix-rendered state, the Nix store, argv, logs, or environment variables. PINs,
reset links, and notification emails remain out of scope. Services without
OIDC/SSO (ntfy first) are the one exception: app-local accounts and tokens come
only from runtime secret files, hashed at runtime into the service's own `/run`
`EnvironmentFile` (0600). See
[Per-user Fields](./reference/per-user-fields.md) for the supported
per-platform surface.

Each tenant reconciles one system from a Nix-rendered JSON state file via a
`Type=oneshot` systemd unit ordered after the system it provisions. A tenant is
not always a Rust crate:

| Kind | Provisions | Tenants |
|------|------------|---------|
| **IdP** (`nix/modules/idp/`) | an identity provider | `rauthy-provision` |
| **service-side OIDC** (`nix/modules/service-oidc/`) | a downstream service's users plus OIDC wiring | `immich-provision`, Forgejo |
| **config-only** (`nix/modules/config-only/`) | service OIDC via shared Nix only, no crate | Vikunja |
| **LDAP** (`nix/modules/ldap/`) | LDAP-backed services | Stalwart, Stalwart 0.16 transport |
| **adapter** (`nix/modules/adapter/`) | a non-tenant third-party app's users plus OIDC client, into kanidm or rauthy | pink-raven |

## Crates

| Crate | Provisions | License |
|-------|------------|---------|
| `immich-provision` | Immich users via a patched short-lived provision token | `AGPL-3.0-only` |
| `rauthy-provision` | Rauthy users, groups, roles, and OIDC clients | `MIT OR Apache-2.0` |
| `vikunja-provision` | Vikunja teams and memberships via the API | `MIT OR Apache-2.0` |
| `forgejo-provision` | Forgejo SSH public keys via the administrative API | `MIT OR Apache-2.0` |
| `github-provision` | GitHub account SSH/OpenPGP public keys and repository collaborators | `MIT OR Apache-2.0` |
| `provenance-t3-enroll` | Native T3 peer links and a private desktop import document for one existing Unix user | `MIT OR Apache-2.0` |

See [Architecture](./concepts/architecture.md) for the tenant taxonomy and the
add-a-tenant checklist. See [Licensing](./reference/licensing.md) for the
mixed-license boundary that keeps the shared core permissive.

## Flake outputs

- `packages.<system>.{identity-cli,immich-provision,rauthy-provision,vikunja-provision,forgejo-provision,github-provision,stalwart016-provision,provenance-t3-enroll,docs,site}`
- `nixosModules.{immich,rauthyServer,rauthy,vikunja,vikunjaProvision,ntfy,forgejo,stalwart,stalwart016,kanidmCredentials,externalApp,identityCli,tuwunel,t3codeCredentials,t3Enrollment,oauth,windmillProvision,n8nProvision}`
- `lib.{immich,rauthy,vikunja,forgejo,stalwart,adapter,passwords,caddy,ntfy,credentials,externalApp,oauth,mkTokenContract}`

## Key guides

- [Third-party External Apps](./guides/external-apps.md): backend-agnostic
  adapter wiring for out-of-scope applications such as pink-raven.
- [Immich Kanidm OIDC Migration](./guides/kanidm-oidc-migration.md): the
  cutover checklist for existing Immich deployments that already hold user
  libraries.
- [RFC 0001: Trusted Local Provisioning for Immich](./rfcs/0001-trusted-local-provisioning.md):
  the design for short-lived local provisioning tokens in Immich.
- [Native T3 Code Environment Enrollment](./guides/t3-native-enrollment.md):
  the own-user peer-link and desktop-import boundary for native T3 Code.
