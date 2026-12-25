# nix-provenance

<!-- simit:badges:start -->

![CI](https://img.shields.io/badge/CI-managed-2088ff) [![docs](https://img.shields.io/badge/docs-enabled-6f42c1)](docs) [![crates.io](https://img.shields.io/badge/crates.io-ready-f46623)](https://crates.io/crates/forgejo-provision)

<!-- simit:badges:end -->

NixOS modules and reconcilers for declarative identity and OIDC provisioning
with Kanidm and Rauthy.

## Identity model

Kanidm owns internal human credentials. Internal users sign in to downstream
services over OIDC, directly through Kanidm or through Rauthy when it fronts
external apps. External users without Kanidm identities set passwords through
Rauthy's email flow.

Downstream service provisioners manage app-side users, profile metadata, roles,
groups, OIDC claims, and service configuration. App/platform-local passwords
are supported only as runtime password-file references, normally
`config.age.secrets.<name>.path`; modules load those files through systemd
credentials and reconcilers store only rotation-marker hashes. Plaintext
passwords must never enter Nix-rendered JSON, the Nix store, argv, logs, or
environment variables. A service without OIDC/SSO may provision app-local
accounts and API tokens from runtime files loaded as systemd credentials.
ntfy's only declarative interface requires its hashes and tokens in a
service-owned `/run` `EnvironmentFile` (mode 0600, built at start).
See [Architecture](docs/src/concepts/architecture.md#tenant-taxonomy) for
the service bootstrap rules.
PINs, app-local password-reset flows, and notification emails remain out of
scope unless the identity model changes. Forgejo may reconcile declared SSH
public keys, and GitHub accounts may reconcile declared SSH and OpenPGP public
keys plus repository collaborator invitations and their acceptance.
Service-side modules do not provision app-local users' private keys, tokens,
or password-like material except under the runtime password handling, the
narrow no-OIDC rules above, and the existing service-minted runtime API-key
exception for declared Immich users (written only to declared runtime paths,
never rendered state). Runtime auth and enrollment adapters handle their own
credentials without embedding them in rendered state.

`nix-provenance` and `secret-manager` have no direct flake or Cargo dependency
on each other. See [Credential-role boundaries](docs/src/concepts/architecture.md#credential-role-boundaries)
for how consumers compose the two engines.

Each **tenant** reconciles one system from Nix-rendered JSON in a `Type=oneshot`
unit ordered after that system. Not every tenant needs a Rust crate:

| Kind | Provisions | Tenants |
|------|-----------|---------|
| **IdP** (`nix/modules/idp/`) | an identity provider | `rauthy-provision` |
| **service-side OIDC** (`nix/modules/service-oidc/`) | a downstream service's users + OIDC wiring | `immich-provision`, `vikunja-provision`, Forgejo |
| **config-only** (`nix/modules/config-only/`) | service OIDC via shared Nix only, no crate | Vikunja SSO |
| **service bootstrap** (`nix/modules/service-bootstrap/`) | a no-OIDC service's app-local admin and API credentials via a trusted local path | `windmill-provision`, `n8n-provision` |
| **LDAP** (`nix/modules/ldap/`) | LDAP-backed services | Stalwart, Stalwart 0.16 transport |
| **adapter** (`nix/modules/adapter/`) | a non-tenant third-party app's users + OIDC client, into kanidm or rauthy | third-party web app |

## Crates

| Crate | Provisions | License |
|-------|-----------|---------|
| [`provenance-core`](crates/provenance-core) | Shared reconciler and runtime secret helpers | `MIT OR Apache-2.0` |
| [`identity-cli`](crates/identity-cli) | Kanidm administration, Rauthy email helpers, and Bitwarden bootstrap writes | `MPL-2.0` |
| [`kanidm-state-render`](crates/kanidm-state-render) | Offline rendering of Kanidm provisioning JSON | `MIT OR Apache-2.0` |
| [`rauthy-state-render`](crates/rauthy-state-render) | Offline rendering of Rauthy provisioning JSON | `MIT OR Apache-2.0` |
| [`immich-provision`](crates/immich-provision) | Immich users via a patched short-lived provision-token | `AGPL-3.0-only` |
| [`rauthy-provision`](crates/rauthy-provision) | Rauthy users / groups / roles / OIDC clients | `MIT OR Apache-2.0` |
| [`vikunja-provision`](crates/vikunja-provision) | Vikunja teams and memberships via the API | `MIT OR Apache-2.0` |
| [`forgejo-provision`](crates/forgejo-provision) | Forgejo SSH public keys via the administrative API | `MIT OR Apache-2.0` |
| [`github-provision`](crates/github-provision) | GitHub account SSH/OpenPGP public keys and repository collaborators | `MIT OR Apache-2.0` |
| [`windmill-provision`](crates/windmill-provision) | Windmill superadmin env, operator logins, workspaces and minted API tokens | `MIT OR Apache-2.0` |
| [`n8n-provision`](crates/n8n-provision) | n8n env-managed owner and named credentials | `MIT OR Apache-2.0` |
| [`provenance-oauth`](crates/provenance-oauth) | Host/user-scoped OAuth enrollment, refresh, and access-only app adapters | `MIT OR Apache-2.0` |
| [`postiz-provision`](crates/postiz-provision) | Postiz OIDC setup and organization API key discovery | `MIT OR Apache-2.0` |
| [`tuwunel-provision`](crates/tuwunel-provision) | Tuwunel Matrix account provisioning and bootstrap | `AGPL-3.0-only` |
| [`stalwart016-provision`](crates/stalwart016-provision) | Stalwart 0.16 registry provisioning in recovery mode | `MIT OR Apache-2.0` |
| [`stalwart-oauth-bootstrap`](crates/stalwart-oauth-bootstrap) | Non-interactive Stalwart OAuth refresh-token bootstrap | `MIT OR Apache-2.0` |
| [`deltachat-auth`](crates/deltachat-auth) | Runtime mailbox login for Delta Chat Desktop | `MIT OR Apache-2.0` |
| [`proton-vpn-auth`](crates/proton-vpn-auth) | Runtime credential and TOTP login for Proton VPN | `MIT OR Apache-2.0` |
| [`provenance-rbw`](crates/provenance-rbw) | Durable desktop `rbw` client and agent lifecycle | `MIT OR Apache-2.0` |
| [`provenance-t3-enroll`](crates/provenance-t3-enroll) | Native T3 Code enrollment for one existing Unix user | `MIT OR Apache-2.0` |

See [LICENSING.md](LICENSING.md) for the per-path SPDX map and permissive-core
rule, and [Architecture](docs/src/concepts/architecture.md) for the tenant
taxonomy and checklist.

## Flake outputs

- `homeModules.proton-vpn` installs the official Proton VPN GUI/CLI and can enroll
  an account from a runtime credential file, including encrypted TOTP material.
  See [Proton VPN account login](docs/src/guides/proton-vpn.md).

- `packages.<system>` — service and auth binaries from the crate table, plus
  `forgejo-cli`, `forgejo-cli-nushell-completion`,
  `oauth-adapters`, `docs`, and `site`. `provenance-oauth` also ships the
  `provenance-claude` launcher.
- `nixosModules.{immich,rauthyServer,rauthy,vikunja,vikunjaProvision,ntfy,forgejo,stalwart,stalwart016,mailserverRelay,alps,kanidmCredentials,externalApp,identityCli,tuwunel,t3codeCredentials,t3Enrollment,oauth,windmillProvision,n8nProvision,postizProvision}` (plus
  `default = rauthy`, a back-compat alias retained only during the canix migration)
- `lib.{immich,rauthy,vikunja,forgejo,stalwart,adapter,passwords,caddy,ntfy,credentials,externalApp,oauth,mkTokenContract}` — `usersFromKanidmPersons`
  for Immich/Rauthy, service-specific `kanidmOAuth2System` helpers and Immich's
  version-selected provision-token patch (`lib.immich.provisionTokenPatchFor` /
  `patchPackage`), Stalwart's kanidm LDAP and OIDC registry helpers, Caddy OIDC
  provider builders (`lib.caddy`), ntfy env-script and token generator
  (`lib.ntfy`), and Paradigm 2 helpers for owned flakes: `adapter`,
  `credentials` (`LoadCredential` binding, runtime-path validation, unit
  ownership, ordering), `externalApp` (pure Rauthy/Kanidm client translation),
  `oauth` (enrollment IDs and manifest builders), and `mkTokenContract` (pure
  non-secret workload-token contracts)
- `homeModules.fj` — installs nixpkgs' `forgejo-cli` plus its validated Nushell
  completion and provides `nix-provenance.fj.enable`.
- `homeModules.fractal` adds named homeservers to Fractal’s login screen.
  Set `nix-provenance.fractal.enable = true` and, for example,
  `nix-provenance.fractal.homeservers.Element = "matrix.org"`. Choose a
  server to start discovery, or type another domain. Sign in and verify
  each device in Fractal. Home Manager never copies a session or its keys.
- `homeModules.github` — per-account user units that reconcile a GitHub
  account's public keys, collaborator invitations, and invitation acceptance.
  See the [GitHub accounts guide](docs/src/guides/github-accounts.md).
- `homeModules.{claude-code,rbw,deltachat,antigravity,t3Enrollment,stalwart-oauth-bootstrap}`
  — Claude runtime token launch, durable `rbw` state, Delta Chat and
  Antigravity login, native T3 Code enrollment, and Stalwart OAuth bootstrap,
  respectively.
- `packages.<system>.{provenance-oauth,oauth-adapters}`, `nixosModules.oauth`, and
  `homeModules.oauth` — shared provider authorization for compatible stock
  applications. OpenAI ChatGPT is supported through OpenCode V2 plugins and OMP
  extensions. See the [shared OAuth guide](docs/src/guides/shared-oauth.md) for
  enrollment, recovery, and the host/user trust boundary.

Enable the CLI in Home Manager, then add a CodeFloe application token
interactively:

```nix
imports = [ inputs.nix-provenance.homeModules.fj ];
nix-provenance.fj.enable = true;
```

```console
$ fj -H codefloe.com auth add-token
application token: …
```

The token remains in fj's per-user credential store; it is not placed in the
Nix store, agenix, or Home Manager configuration.

For a token already managed by agenix, let the module register it after the
agenix user service is ready. The token is read from the transient agenix path
and passed to fj over stdin; no persistent Home Manager token file is created:

```nix
nix-provenance.fj.applicationToken = {
  enable = true;
  host = "codefloe.com";
  tokenFile = config.age.secrets.can-codefloe-token.path;
};
```

## Stalwart 0.16 listener PROXY trust

On an explicitly declared listener, `proxyTrustedNetworks` restricts which
connection sources may supply a HAProxy PROXY header:

```nix
services.stalwart016.listeners.submission = {
  bind = ["10.77.0.2:587"];
  protocol = "smtp";
  useTls = true;
  proxyTrustedNetworks = ["10.77.0.1/32"];
};
```

Declare the other required listeners alongside it. The addresses above are
examples; use the enrolled proxy's exact transport address and restrict listener
admission separately in the firewall. Trusting a proxy supplies client metadata,
not SMTP relay permission or application authentication. HAProxy sends the header
with `send-proxy`, before STARTTLS or implicit TLS. Health probes from a trusted
source also need that header.

The option has three reconciliation states:

- `null` (default): leave the listener's registry override unmanaged.
- A nonempty list: replace `overrideProxyTrustedNetworks` with that exact set.
- `[]`: clear the listener override and inherit
  `SystemSettings.proxyTrustedNetworks`. Clearing does **not** disable a nonempty
  system-wide trust policy. Keep the system setting empty for listener-only trust.

`stalwart016-proxy-eval` checks serialization and invalid address rejection.
`stalwart016-proxy-vmtest` exercises the actual Stalwart/HAProxy listeners,
STARTTLS/IMAPS, client identity, relay rejection and set/unmanaged/replace/clear
transitions. The fixture generates its credentials inside the test VM.

## Third-party adapter (`lib.adapter` / `nixosModules.externalApp`)

Closed-source or out-of-scope apps can use one schema to
declare users and an OIDC client in Kanidm or Rauthy, without a tenant or a
per-app module, library, or crate. Choose a credential strategy for each user:

- `adapter.kanidmLogin` — the user already has a kanidm identity (federated;
  nothing emailed). On the rauthy backend this is a passwordless auto-link user.
- `adapter.passwordInitByEmail { redirectUri ? null; }` — a native Rauthy user
  Rauthy emails a one-time set-password link to. **Requires SMTP (e.g. relaying
  through Stalwart) on the Rauthy host.** Rauthy-backend only.
- `adapter.passwordFromFile { passwordFile; }` — a native Rauthy user whose
  initial password is loaded from a runtime password file such as an agenix
  secret. Rauthy owns the password after account creation; later declarative
  changes warn and update only the marker hash. Rauthy-backend only.

```nix
services.provenance.externalApps.example-app = {
  backend = "rauthy";                                  # outward-facing → Rauthy
  loginUrl = "https://app.example.com/login";
  redirectUris = ["https://app.example.com/auth/callback"];
  postLogoutRedirectUris = ["https://app.example.com/"];
  allowedOrigins = ["https://app.example.com"];
  users = {
    alice.email = "alice@example.com";
    alice.credential = inputs.nix-provenance.lib.adapter.kanidmLogin;      # federated
    bob = { email = "bob@example.com";
            credential = inputs.nix-provenance.lib.adapter.passwordInitByEmail {}; };
    carol = { email = "carol@example.com";
              credential = inputs.nix-provenance.lib.adapter.passwordInitByEmail {}; };
  };
};
```

See the [Third-party External Apps guide](docs/src/guides/external-apps.md) for
the full surface, the `accessGroup` option, the kanidm backend, and consumer
federation wiring.

## Development

```sh
cargo test
nix flake check --no-build
nix flake check
```
