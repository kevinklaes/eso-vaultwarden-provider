# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.0.4] - 2027-01-01

Updating needs no change, except in a policy that has an empty entry in a list.

### Security

- **A grant whose only namespace was empty applied to every namespace.** In
  0.0.3 and before, an entry under `namespaces` with nothing after its dash was
  dropped. When no other entry was left, the store's token could read the items
  of that grant for any namespace. This happens easily when the name is
  commented out:

  ```yaml
  namespaces:
    - # prod
  ```

  To find it in your policy, look under `namespaces` for an entry with nothing
  or only a comment after its dash, or with `null` or `~`. Write the namespace
  there, or remove the whole grant if nobody should have it. Don't remove only
  the `namespaces` key: a grant without it applies to every namespace.

  The provider now refuses such a policy. At start it stops with an error that
  gives the line. A provider that is already running keeps the previous policy
  and logs the error.
- An empty entry is refused in every list of the policy, also beside valid ones:
  `namespaces`, `collections`, `organizations`, `grants` and `stores`.
- Two rare ways to write a grant had the same effect and are refused too: an
  empty `namespaces` list in a grant with the YAML tag `!!null`, and one whose
  key is written as a YAML alias.

### Fixed

- Errors about the policy no longer repeat a key that can be a token, for
  example when the space after `tokenHash:` is missing, or the start of a value
  of the wrong type. They give the line.

### Changed

- The policy is read with version 4 of the YAML library. A policy without empty
  entries grants the same as before. Only very unusual files are newly refused,
  such as `personal` with a YAML tag that is not for true or false, or a chain of
  more than a hundred stores that each merge the one before.
- Several mistakes in a policy are reported on one line, separated by
  semicolons.

## [0.0.3] - 2026-12-30

The first release in the public repository. 0.0.1 and 0.0.2 came out before
it, so they have no tag or release here.

### Added

- Tested against External Secrets Operator 3.0, beside 2.15.
- The release on the GitHub copy is created or updated by CI for every `v*`
  tag, with the same notes and the GHCR image; *Publish image* has a `tag`
  input to mirror an existing release.
- Specs of what the provider does today, in `openspec/specs/`, one per area.
  CI and `make specs` check them.

### Changed

- A Vaultwarden URL with an `@` after the host is refused. Percent-encode the
  login, and write `%40` for an `@` in the path.
- An unknown path on the port of the secret API, `/healthz` and `/metrics`
  included, gets 400 with a JSON error instead of 404.
- `--sync-interval` and `--full-sync-interval` must be more than 0, and
  `--policy-reload-interval` and `--max-stale` must be 0 or more. **A deployment
  with a refused value no longer starts.**
- A text flag whose value starts with `--` is refused, because its value was
  forgotten.

### Fixed

- Logs, errors and the usage text no longer repeat a login in the Vaultwarden
  URL. The `started` line shows the scheme and the host only.
- Logs, errors and the usage text no longer repeat the value of `tokenFile` or
  `tokenHash`, or the paths of the credentials and TLS files. A file that
  cannot be read is named by its store, file name or flag, with the cause.
- The error for a proxy that cannot be reached no longer names the proxy's host,
  address or port, which can be a part of a login that is not percent-encoded.
- A property that the item lacks is 404 only after a check with Vaultwarden, as
  for an item that is not found, and 503 when Vaultwarden cannot be asked.
- A query that cannot be read gets 400. Its unreadable part was ignored.
- The error for a connection that breaks while an answer is read no longer holds
  an address or port.

## [0.0.2] - 2026-12-17

### Added

- OCI labels on the image: `org.opencontainers.image.source`,
  `org.opencontainers.image.licenses` and
  `org.opencontainers.image.description`.
- The *Mirror release to GHCR* workflow, which copies a release already on
  Harbor to `ghcr.io/kevinklaes/eso-vaultwarden-provider` by digest, without
  rebuilding it.

### Changed

- CI runs on Forgejo's runners. The image is built for linux/amd64 only,
  tagged with the commit sha and, on a release, the version, pushed to
  Harbor and copied with the same digest to
  `ghcr.io/kevinklaes/eso-vaultwarden-provider`. arm64 images are no longer
  built.
- The Flux example no longer enables the `private-registry` component: the
  default image is public on GHCR.
- The Flux example no longer needs git credentials: the repository is public,
  so `source.yaml` has no `secretRef`.

### Fixed

- The Flux install guide creates the provider's namespace in step 4. It was
  only created in step 3's optional pull-secret block, so step 4 failed with
  "namespace not found" on the default public image.

## [0.0.1] - 2026-12-12

First version.

### Added

- Serves Vaultwarden items to the External Secrets Operator's webhook
  provider: single properties, or whole items for `dataFrom.extract`.
- Items from organization collections and from the service account's personal
  vault; logins, secure notes, cards, identities and SSH keys; custom fields.
- Sign-in with a personal API key; vault decryption with PBKDF2-SHA256 or
  Argon2id accounts.
- Access policy with one token per store, grants per organization and
  collection, and optional grants per Kubernetes namespace for
  ClusterSecretStores. The policy file is reloaded while running.
- Change detection by polling the account's revision date, a periodic full
  sync, and an immediate check when an unknown item is requested.
- Refuses to answer from a copy of the vault that is older than `--max-stale`.
- Answers "no such item" (404) only when it is sure. When Vaultwarden could
  not be asked, or an item or organization inside the store's scope could not
  be decrypted, the answer is 503, so External Secrets never deletes a Secret
  on a guess.
- Strict policy file: unknown keys, empty `namespaces`, namespace patterns
  other than `*` and `?`, and ids that are not ids are errors.
- Limits on what the server can make the provider allocate:
  `--max-kdf-memory` and `--max-response-size`.
- Honours "hide passwords" for passwords, authenticator keys, SSH private
  keys, card numbers and codes, and hidden custom fields.
- Health endpoints and Prometheus metrics.
- Kustomize base with components for a private CA, plain-HTTP Vaultwarden and
  a private image registry; examples for Flux and plain Kustomize.
- Tested against Vaultwarden 1.34.3, 1.35.8, 1.36.0 and 1.37.5 and against
  External Secrets Operator 2.15.

[0.0.4]: https://github.com/kevinklaes/eso-vaultwarden-provider/releases/tag/v0.0.4
[0.0.3]: https://github.com/kevinklaes/eso-vaultwarden-provider/releases/tag/v0.0.3
