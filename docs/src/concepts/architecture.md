# Architecture

`nix-provenance` is a DRY monorepo of declarative identity/OIDC provisioners and
their NixOS modules. Every tenant shares one **spine**:

> a Nix option tree → `builtins.toJSON` state file (`writeText`) → an idempotent
> HTTP-admin reconciler binary → a `Type=oneshot RemainAfterExit` systemd unit
> ordered `after` the system it provisions, with the credential resolved from a
> runtime file/env, never a Nix store path.

Kanidm owns internal human credentials. Rauthy sends set-password emails to
external users. Service modules may manage declared platform-local passwords
only through runtime files (for example agenix) passed as systemd credentials;
in their own rotation state, reconcilers store only rotation-marker hashes.
PINs, reset-link flows, and notification emails are out of scope; see
[Per-user Fields](../reference/per-user-fields.md).

Reconcilers share the same control shape:

```
match (spec.present, current) {
  (true,  None)    => create,
  (true,  Some(x)) => update if drifted,
  (false, Some(x)) => delete if allowed,
  (false, None)    => noop,
}
```

## Tenant taxonomy

A **tenant is not always a crate.** The `nix/modules/` directory encodes the
kind:

| Directory | Kind | Reconciler | Examples |
|-----------|------|------------|----------|
| `idp/` | provisions an **identity provider** | Rust crate | `rauthy-provision` (kanidm uses upstream `kanidm-provision`) |
| `service-oidc/` | wires a **downstream service** to OIDC plus reconciles its users | Rust crate | `immich-provision`, `vikunja-provision`, Forgejo SSH keys |
| `config-only/` | service OIDC via **shared Nix only** | none | Vikunja SSO |
| `ldap/` | **LDAP**-backed services | none (not the HTTP spine) | Stalwart |
| `service-bootstrap/` | a service **without OIDC** whose app-local admin and API credentials are bootstrapped through a trusted local path | Rust crate | `windmill-provision`, `n8n-provision` |
| `adapter/` | a **non-tenant** third-party app's users plus OIDC client, into kanidm or rauthy | none (writes the IdP's own provisioner) | third-party web app |

Stalwart 0.16 replaced nixpkgs' 0.15 TOML config with a JSON datastore
bootstrap and Stalwart registry objects applied over JMAP.
`nixosModules.stalwart016` renders `/etc/stalwart016/config.json`, runs
`stalwart.service`, and uses `stalwart-cli apply` in recovery mode for
NetworkListener and migration/registry documents. `nixosModules.stalwart` emits
Stalwart's `Ldap` registry object for the Kanidm directory, targeting that
transport or a host-specific registry plan.

The Kanidm LDAP helper deliberately keeps `bindDn = "dn=token"` and
`bindAuthentication = true`: Stalwart must search with a Kanidm service-account
token, then bind as the user. Setting `bindAuthentication = false` makes
Stalwart attempt a local password-hash comparison that Kanidm cannot satisfy.
The directory swap must change only `storage.directory` and the directory
registry object; `storage.data`, `storage.blob`, `storage.fts`, and
`storage.lookup` stay on the mailbox datastore so mailbox contents survive.
Kanidm's LDAP gateway exposes only POSIX-enabled persons, so mailbox users need
POSIX attributes and a `mail` value before cutover.

The `service-bootstrap/` kind extends the no-OIDC exception (ntfy was first) to
services whose open-source edition has no SSO. `windmill-provision` and
`n8n-provision` read every secret from runtime files loaded as systemd
credentials, and only these two derived artifacts touch disk, both for the
service's own consumption:

- **Service-root-secret exception (Windmill).** Windmill reads
  `SUPERADMIN_SECRET` only from its environment; it has no `_FILE` variant and
  no config-file option. An `ExecStartPre=+` step therefore renders it into a
  root-owned 0600 `EnvironmentFile` under `/run/windmill-provision` (tmpfs,
  recreated at each start). It never appears in `Environment=`, argv, logs or
  the store. The server and the reconciler are the only readers.
- **n8n owner hash.** n8n's env-managed owner takes a bcrypt *hash*
  (`N8N_INSTANCE_OWNER_PASSWORD_HASH`), not a password. A root
  `n8n-owner-env` oneshot (which n8n requires, and which holds the password as a
  systemd credential) hashes the password file into a 0600 `EnvironmentFile`
  under `/run` when it starts or restarts, reusing the stored hash while the
  password is unchanged.
- **Windmill users.** The open-source Windmill server cannot create users or
  set passwords over HTTP, so the reconciler writes an argon2id hash into the
  local `password` table through `psql` (hash on stdin only) and uses the API
  for the rest. Minted API tokens are server-generated and stored at the
  declared path with the declared owner, group and mode. Declared scripts
  (content from a file) and variables (value from a systemd credential, read at
  run time) go over the same loopback API, and n8n workflows are imported the
  same way with their credential references bound to provisioned credentials;
  none of these produce a file on disk. An `n8n-deactivate` oneshot unpublishes
  workflows declared `active = false`. It loads only the owner password and
  inactive names, so a missing credential file or corrupt registry cannot
  leave an old webhook serving.

The `adapter/` lets out-of-scope apps reuse rauthy or kanidm
without adding a module, lib, or crate. It maps one user schema to
`services.rauthy.provision` / `services.kanidm.provision` in Nix, with no
reconciler. The [external apps guide](../guides/external-apps.md) covers
`passwordInitByEmail` (Rauthy's set-password email, requiring SMTP such as
Stalwart) and `passwordFromFile` (Rauthy's create-time initial password from an
agenix-style file).

## Shared code

- `crates/provenance-core` (`MIT OR Apache-2.0`): the permissive reconciler
  plumbing shared by both binaries (HTTP client builder, readiness poll,
  response/error handling, secret resolution, present-spec serde, set ops, the
  `Summary` counter). See [Licensing](../reference/licensing.md) for why the
  core must stay permissive.
- `nix/lib/`: `usersFromKanidmPersons` per tenant (the immich and rauthy
  variants have opposite semantics; they are not merged).

## Credential-role boundaries

`nix-provenance` and `secret-manager` are sibling engines. Neither declares the
other as a flake input or Cargo dependency. Consumers compose them through
runtime secret files, stdin, or private pipes and own the fleet configuration,
recipients, paths, and orchestration.

`nix-provenance` owns identity, authentication, authorization, and application
and IdP reconciliation. `secret-manager` owns the encrypted lifecycle in
consumer-owned `age/secrets/` trees: layout, metadata, value-free inventory,
agenix declarations, generators and rekeying, store-coupled acquisition and
rotation, and delivery to external secret slots such as forge Actions and
Kubernetes Secrets. Its account catalogue maps logical service accounts to
`(sourceHost, secretName)` store sources, not to people in an IdP.

### Store sources, recovery checkpoints, and bootstrap files

- `age/secrets/` holds encrypted source artifacts managed by `secret-manager`.
- `crates/provenance-oauth/src/age_file.rs` encrypts durable, host-local OAuth
  recovery state in process to public recovery recipients. `checkpoint.age` is
  a host-local recovery artifact, not an agenix source. Separately,
  `provenance-oauth authorize --secret` (with optional `--rekey`) can install
  enrollment ciphertext at a caller-supplied source path and invoke
  `agenix rekey -a` on request without owning store layout, recipients, or
  fleet policy; `provenance-oauth` never shells out to a vault client or
  manages vault sessions.
- `provenance-core::generated_secret` handles host-local runtime and service
  bootstrap secret files, never the `age/secrets/` Git tree. For example,
  `nix-provenance` owns the Rauthy server, reconciliation, and generated
  provisioning API keys on supported Rauthy versions (server encryption and
  cluster secrets remain separate). `secret-manager rauthy-env` is a legacy
  initial env-file bootstrap helper; existing Rauthy databases restore or edit
  their matching env file rather than regenerating `ENC_KEYS`.

### Bitwarden and application login

| Component | Role |
|-----------|------|
| `homeModules.rbw` (`crates/provenance-rbw`) | Keeps the desktop `rbw` client, agent, pinentry, and existing user's login state usable across restarts without relying on disposable caches. It does not import vault items into `age`. |
| `crates/secret-manager/src/rbw.rs` *(sibling engine)* | Reads through an already-enrolled `rbw` session for protected vault-to-`age` import. It does not own the session lifecycle. |
| `identity-cli bitwarden upsert` (`crates/identity-cli/src/bitwarden.rs`) | Creates or updates vault items via `bw` for operator bootstrap. It is not a host daemon or an unattended vault reader. |

- **Claude Code:** `secret-manager claude token` encrypts the setup token into
  the consumer's `age/` tree. `homeModules.claude-code` uses
  `provenance-claude` to read the materialized runtime file and launch Claude
  with the token on fd 3.
- **Proton VPN:** `secret-manager` supplies protected `rbw` reads and
  `StreamEncryptor`; `proton-vpn-auth` owns the app-specific credential schema,
  TOTP projection, validation, and login. The consumer connects the read,
  projection, and encryption steps and supplies the runtime credential file.

### GitHub OpenPGP keys

Assign one writer to each GitHub account's GPG key set (`user/gpg_keys`).
`secret-manager gpg publish` imperatively publishes an existing armored public
key across forges, checks the full fingerprint, and never deletes.
[`homeModules.github`](../guides/github-accounts.md) runs `github-provision` to
reconcile the account's SSH/GPG keys and collaborators, including invitations
and acceptance. It matches GPG keys by long key ID and can delete keys
declared absent with `allowDelete = true`. Do not run both writers against
the same account's GPG keys.

### Paradigm 2 systemd bindings

Use `secret-manager.lib.mkCredentialBinding` to bind one runtime secret path
into `LoadCredential=` when a flake depends only on `secret-manager`. Use
`nix-provenance.lib.credentials` for strict runtime-path and identifier
validation, unit ownership checks (`isTemplateOwned`, `isInstanceOwned`),
combined OAuth and secret materialization ordering (`mkUnitOrdering`,
`mkUnitBinding`), multiple bindings (`mkLoadCredential`, `mkLoadCredentials`),
or value-free public manifests (`mkCredentialManifest`).

## Adding a tenant

1. Pick the kind: the `nix/modules/<kind>/` directory.
2. **Crate tenants** (`idp` / `service-oidc`):
   - `crates/<name>/`: depend on `provenance-core`; keep service-specific
     request-building and reconcile bodies local; keep `reqwest` TLS features
     per-crate, not in `[workspace.dependencies]`.
   - add the member to the root `Cargo.toml`.
   - `nix/modules/<kind>/<name>.nix`: render `services.<svc>.provision` to a `toJSON`
     state file run by a oneshot unit.
   - `nix/modules/test/<name>-eval.nix` plus a `*-module-eval` check.
   - Add `packages.<name>` with isolated `cargoArtifacts`, and the crate's checks.
   - tag releases as `<name>-vX`.
3. **Config-only / LDAP tenants:** add only the `nix/modules/<kind>/<name>.nix`
   wiring unless the upstream service also needs a packaged binary or overlay.
   Stalwart 0.16 is the exception: it exposes `nixosModules.stalwart016`
   and `packages.<system>.stalwart016-provision` because nixpkgs' stock
   service module is not compatible with the 0.16 registry model. The server
   and CLI binaries come from nixpkgs.
4. Update `REUSE.toml` with the new paths' SPDX and `README.md`'s tables.
