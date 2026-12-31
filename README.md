<h1 align="center">eso-vaultwarden-provider</h1>
<p align="center">
  <a href="CHANGELOG.md"><img alt="Version" src="https://img.shields.io/badge/dynamic/yaml?url=https%3A%2F%2Fraw.githubusercontent.com%2Fkevinklaes%2Feso-vaultwarden-provider%2Fmain%2Fdeploy%2Fbase%2Fkustomization.yaml&amp;query=%24.images%5B0%5D.newTag&amp;label=version"></a>
  <a href="https://github.com/kevinklaes/eso-vaultwarden-provider/actions/workflows/github.yml"><img alt="Build" src="https://img.shields.io/github/actions/workflow/status/kevinklaes/eso-vaultwarden-provider/github.yml?branch=main&amp;label=build"></a>
  <a href="https://github.com/kevinklaes/eso-vaultwarden-provider/stargazers"><img alt="Stars" src="https://img.shields.io/github/stars/kevinklaes/eso-vaultwarden-provider?style=flat"></a>
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-blue"></a>
</p>
<p align="center"><a href="https://buymeacoffee.com/kevinklaes"><img src="https://cdn.buymeacoffee.com/buttons/v2/default-yellow.png" height="41" alt="Buy me a coffee"></a></p>

Use a self-hosted [Vaultwarden](https://github.com/dani-garcia/vaultwarden) as
a secret store for Kubernetes, through the
[External Secrets Operator](https://external-secrets.io) (ESO).

Keep database passwords, API keys and SSH keys in Vaultwarden, organized in
organizations and collections as usual. Declare in Kubernetes which of them a
workload needs, and they appear as ordinary Kubernetes Secrets that follow
every change made in Vaultwarden.

**You need** a Vaultwarden server that the cluster can reach, External Secrets
in the cluster, and a Vaultwarden user of its own for the provider.

**Status: early.** New and not yet widely used. Every commit is tested against
five Vaultwarden releases and against External Secrets 2 and 3 in a throwaway
cluster, with invented data. Not tested: the official Bitwarden server, and
any architecture other than `linux/amd64`.

```yaml
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata:
  name: database
  namespace: payments
spec:
  refreshInterval: 5m
  secretStoreRef:
    kind: ClusterSecretStore
    name: vaultwarden
  target:
    name: database
  data:
    - secretKey: password
      remoteRef:
        key: payments-db        # the item's name or id in Vaultwarden
        property: password      # username, password, notes, a custom field, ...
```

## Why

External Secrets has two Bitwarden integrations, and neither fits a
self-hosted Vaultwarden with organizations:

- The **Bitwarden Secrets Manager** provider talks to Bitwarden's separate
  Secrets Manager product, which Vaultwarden does not implement.
- The documented **webhook + Bitwarden CLI** recipe runs `bw serve` in a pod.
  It works, but the CLI holds one unlocked session that has to be kept alive
  and re-synced by hand, it exposes the whole vault to anything that can reach
  it, and it has no notion of which namespace may read which collection.

This project is a small service written for exactly this job. It speaks
Vaultwarden's own API, decrypts the vault itself, and puts an access policy in
front of it.

## What it does

- **Organizations and personal items.** Serves items from every organization
  collection the service account can read, and from its personal vault.
- **Access policy.** Each SecretStore gets its own token. A policy file says
  which organizations and collections that token may read, optionally per
  Kubernetes namespace. Anything not granted looks exactly like an item that
  does not exist.
- **Always current.** Polls Vaultwarden for changes (every 60 seconds by
  default) and looks again at once when asked for an item it does not know.
- **Fails safe.** If Vaultwarden is unreachable for too long, it answers
  "unavailable" rather than "not found", so External Secrets keeps the existing
  Kubernetes Secrets instead of deleting them.
- **Read-only.** It never writes to Vaultwarden.
- **Small.** One static Go binary in a distroless image, running as non-root
  with a read-only filesystem. Three dependencies beyond the Go standard
  library. Health checks and Prometheus metrics included.
- **Both key derivation functions:** PBKDF2-SHA256 and Argon2id.

## How it works

```
 Vaultwarden  <──────  eso-vaultwarden-provider  <──────  External Secrets  ──────>  Kubernetes
               sync &   decrypted vault in memory   GET     webhook provider   writes   Secrets
               decrypt  + access policy             /v1/secret
```

1. The provider signs in to Vaultwarden as a dedicated user with that user's
   API key, downloads the encrypted vault and decrypts it in memory with the
   user's master password. Nothing is written to disk.
2. External Secrets is configured with its built-in
   [webhook provider](https://external-secrets.io/latest/provider/webhook/) to
   call the provider for every `remoteRef`.
3. The provider checks the caller's token against the policy and returns the
   requested value, or 404.

More in [docs/architecture.md](docs/architecture.md).

## Getting started

**[docs/install-flux.md](docs/install-flux.md)** is the step-by-step guide:
service account in Vaultwarden, credentials, policy, Flux manifests, first
ExternalSecret. It also covers plain Kustomize.

In short:

1. Create a dedicated Vaultwarden user, add it to your organization with
   read-only access to the right collections, and note its API key.
2. Put its API key and master password into a Kubernetes Secret.
3. Generate a token per store and write the policy.
4. Deploy [`deploy/base`](deploy/base) with Flux or Kustomize. The image is
   `ghcr.io/kevinklaes/eso-vaultwarden-provider`. It is public, so no pull
   secret is needed; pin it by digest, which the release run's summary
   records.
5. Create a `ClusterSecretStore` from
   [`deploy/examples/external-secrets`](deploy/examples/external-secrets) and
   start writing `ExternalSecret`s.

## Addressing secrets

| `remoteRef` field | Meaning |
| --- | --- |
| `key` | The item's **id** or its exact, case-sensitive **name**. If several readable items share a name, the request fails and asks for the id. |
| `property` | Which value of the item: `username`, `password`, `totp`, `uri`, `notes`, `name`, the SSH key attributes `privateKey`, `publicKey` and `fingerprint`, card and identity attributes, or the name of a custom field. |

Leave `property` out with `dataFrom.extract` to copy every value of an item
into one Kubernetes Secret. A secure note that holds JSON can be split into
keys the same way. Details and all property names:
[docs/configuration.md](docs/configuration.md#properties).

## Documentation

| | |
| --- | --- |
| [Install with Flux](docs/install-flux.md) | From nothing to a synced Secret |
| [Configuration](docs/configuration.md) | Flags, policy file, properties, HTTP API, metrics |
| [Security](docs/security.md) | What is protected, what is not, and how to harden it |
| [Architecture](docs/architecture.md) | How the pieces fit and why |
| [Troubleshooting](docs/troubleshooting.md) | Symptoms and fixes |
| [Development](docs/development.md) | Building, testing, project layout |
| [Specs](openspec/specs/) | What the provider does today, one file per area |
| [Changelog](CHANGELOG.md) | What changed in each version |
| [Upstream review](docs/upstream-review.md) | What reviewers asked of the in-tree Vaultwarden provider, and how this project answers each point |

## Compatibility

| | Tested |
| --- | --- |
| Vaultwarden | 1.34.3, 1.35.8, 1.36.0, 1.37.5 and `latest`, on every commit |
| External Secrets Operator | 2.15 and 3.0 (`external-secrets.io/v1`), on every commit |
| Key derivation | PBKDF2-SHA256, Argon2id |
| Architectures | `linux/amd64` |

Vaultwarden 1.33 and older are untested. The official Bitwarden server speaks
the same protocol but is untested as well.

## Limitations

- **Read-only.** No `PushSecret`, no generators.
- **No search.** `dataFrom.find` is not available, because the External
  Secrets webhook provider does not support it.
- **No attachments.** Only the fields of an item are served, not attached
  files.
- **User API key only.** The provider signs in as a user, not with an
  organization API key (which cannot decrypt items).
- **No account encryption v2.** Accounts using Bitwarden's newer account
  encryption scheme are refused with a clear error. Vaultwarden does not create
  such accounts today.
- **One replica.** The vault copy lives in memory per pod. Running several
  replicas works but each signs in and syncs separately.

## Contributing

Bug reports, questions and pull requests are welcome:
[CONTRIBUTING.md](CONTRIBUTING.md) says how one gets in. Report security
problems privately, as [SECURITY.md](SECURITY.md) describes.

## License

Licensed under the [Apache License, Version 2.0](LICENSE); see also
[NOTICE](NOTICE). The software is provided "as is", without warranties or
conditions of any kind.

This project is not affiliated with Bitwarden, Vaultwarden or the External
Secrets Operator. It contains no code from any of them.
