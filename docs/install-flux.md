# Install with Flux

This guide takes you from nothing to a Kubernetes Secret filled from
Vaultwarden. It assumes:

- a Vaultwarden server your cluster can reach,
- the [External Secrets Operator](https://external-secrets.io) installed in the
  namespace `external-secrets`,
- [Flux](https://fluxcd.io) managing the cluster from a Git repository (called
  the *fleet repository* below).

Without Flux, the same manifests work with plain Kustomize; see
[Without Flux](#without-flux) at the end.

The steps:

1. [Create a service account in Vaultwarden](#1-create-a-service-account-in-vaultwarden)
2. [Collect the ids](#2-collect-the-ids)
3. [Choose the version and the image](#3-choose-the-version-and-the-image)
4. [Create the credentials Secret](#4-create-the-credentials-secret)
5. [Create a store token](#5-create-a-store-token)
6. [Add the provider to the fleet repository](#6-add-the-provider-to-the-fleet-repository)
7. [Create the store and a first ExternalSecret](#7-create-the-store-and-a-first-externalsecret)
8. [Check that it works](#8-check-that-it-works)

## 1. Create a service account in Vaultwarden

The provider signs in as an ordinary Vaultwarden user. Use a dedicated one, so
that its access is exactly what Kubernetes should see and nothing more.

1. **Create the user.** Register a new account in the web vault, for example
   `eso@example.com`. If sign-ups are disabled, invite the address from the
   Vaultwarden admin page first. Give it a long random master password and keep
   it: the provider needs it to decrypt the vault. Both key derivation
   settings, PBKDF2 and Argon2id, are supported.

2. **Add it to the organization.** As an organization owner or admin, open the
   organization, go to **Members** and invite the service account as a
   **User** (not admin or owner). Give it read-only access (**Can view**,
   called **View items** in newer web vaults) to the collections Kubernetes
   should read, and nothing else. Do not pick the variant that hides
   passwords: the provider honours it and would not serve the passwords.

3. **Accept and confirm.** If your Vaultwarden sends email, open the
   invitation from the service account's mailbox and accept it; without email,
   Vaultwarden skips this step. Then, as the owner or admin again, **confirm**
   the member under **Members**. Confirming is what hands the organization's
   key to the service account; until then the provider logs the organization
   as locked and serves none of its items.

4. **Get the API key.** Signed in as the service account, open
   **Settings → Security → Keys → View API key**. Note the `client_id` (it
   starts with `user.`) and the `client_secret`.

Items in the service account's own vault are *personal* items. The provider can
serve those too, if the policy grants it.

Save the three values into files, without a trailing newline:

```sh
printf %s 'user.xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx' > client-id
printf %s 'the client secret'                         > client-secret
printf %s 'the master password'                       > master-password
```

## 2. Collect the ids

The policy names organizations and collections by id, because names can be
changed by anyone with access.

- **Organization id:** open the organization in the web vault. The address
  contains `/organizations/<organization id>/`.
- **Collection id:** select the collection inside the organization. The address
  ends in `collectionId=<collection id>`.
- **Item id** (optional, for ExternalSecrets that should not depend on an
  item's name): open the item. The address contains `itemId=<item id>` (older
  web vaults show `cipherId=`).

## 3. Choose the version and the image

This repository and the default image,
`ghcr.io/kevinklaes/eso-vaultwarden-provider`, are public, so neither needs
credentials.

### The release tag

Flux fetches the manifests at the version tag in `source.yaml` (`ref.tag`).
Use a released version; [CHANGELOG.md](../CHANGELOG.md) lists them. The
manifests at that tag reference the image of the same version, which is built
for linux/amd64 only.

### Your own image

This is optional. To build the image yourself, run `make image`, push the
result to a registry of your choice and point the `images` entry at it (see
step 6).

**Image pull secret**, only if you override the image with one from a
private registry. Create it in the provider's namespace and enable the
`private-registry` component (step 6). Create the namespace first (step 4)
if it does not exist yet:

```sh
kubectl -n eso-vaultwarden-provider create secret docker-registry eso-vaultwarden-provider-pull \
  --docker-server=registry.example.com \
  --docker-username='<a registry account with pull access>' \
  --docker-password=<its secret>
```

## 4. Create the credentials Secret

```sh
kubectl create namespace eso-vaultwarden-provider

kubectl -n eso-vaultwarden-provider create secret generic eso-vaultwarden-provider-credentials \
  --from-file=client-id=./client-id \
  --from-file=client-secret=./client-secret \
  --from-file=master-password=./master-password
```

If you keep Secrets in Git with SOPS or Sealed Secrets, add
`--dry-run=client -o yaml` to get the manifest and encrypt that instead.

Delete the three files afterwards.

## 5. Create a store token

Every SecretStore or ClusterSecretStore gets its own random token. External
Secrets sends it with each request; the provider's policy says what that token
may read. The policy only holds the token's SHA-256 hash, which is safe to
commit.

```sh
openssl rand -hex 32 | tr -d '\n' > token
echo "sha256:$(sha256sum < token | cut -d' ' -f1)"     # macOS: shasum -a 256
```

Keep the printed `sha256:…` value for the policy in step 6.

Give the token to External Secrets. For a ClusterSecretStore the Secret lives
in the operator's namespace. The label is required: External Secrets refuses
to read webhook Secrets without it.

```sh
kubectl -n external-secrets create secret generic vaultwarden-provider-token \
  --from-file=token=./token
kubectl -n external-secrets label secret vaultwarden-provider-token \
  external-secrets.io/type=webhook
```

Delete the `token` file afterwards.

## 6. Add the provider to the fleet repository

Copy the directory [`deploy/examples/flux`](../deploy/examples/flux) into the
path Flux reconciles for your cluster, for example
`clusters/<cluster>/eso-vaultwarden-provider/`, and edit three files.

**`config.yaml`** – where Vaultwarden is:

```yaml
data:
  VAULTWARDEN_URL: https://vault.example.com
```

**`policy.yaml`** – what the token from step 5 may read. This example lets
every namespace read the service account's personal items and every collection
it can see in one organization:

```yaml
data:
  policy.yaml: |
    stores:
      - name: cluster
        tokenHash: "sha256:<the hash from step 5>"
        grants:
          - personal: true
            organizations:
              - id: "<organization id>"
                collections: ["*"]
```

To give different namespaces different access, add `namespaces` to the grants:

```yaml
        grants:
          - namespaces: ["platform", "platform-*"]
            personal: true
            organizations:
              - id: "<organization id>"
                collections: ["*"]
          - namespaces: ["payments"]
            organizations:
              - id: "<organization id>"
                collections: ["<collection id>"]
```

Replace every `<…>` placeholder. The provider checks the file when it starts
and refuses a placeholder, a name where an id belongs or a malformed hash,
with a log message that names the store and the problem.

The full format is in [configuration.md](configuration.md#policy-file).

**`release.yaml`** – pick the optional components:

| Component | Use it when |
| --- | --- |
| `../components/private-registry` | you override the image with one from a private registry (step 3) |
| `../components/private-ca` | Vaultwarden's certificate is signed by your own CA |
| `../components/allow-http` | Vaultwarden is only reachable over `http://` |

For `private-ca`, also create the CA ConfigMap:

```sh
kubectl -n eso-vaultwarden-provider create configmap eso-vaultwarden-provider-ca \
  --from-file=ca.crt=./your-ca.pem
```

To use an image from another registry, add this to `release.yaml` under `spec`.
Pin it by digest, so the image can't change under the same tag:

```yaml
  images:
    - name: ghcr.io/kevinklaes/eso-vaultwarden-provider
      newName: registry.example.com/eso-vaultwarden-provider
      digest: sha256:<digest>
```

Commit and push. Then:

```sh
flux reconcile kustomization flux-system --with-source
flux get kustomizations eso-vaultwarden-provider
kubectl -n eso-vaultwarden-provider get pods
```

The pod becomes ready once it has signed in and decrypted the vault. Its log
then shows a line like:

```json
{"level":"INFO","msg":"vault synced","items":12,"undecryptable":0}
```

If the pod restarts instead, the log says why; see
[troubleshooting.md](troubleshooting.md).

## 7. Create the store and a first ExternalSecret

Apply [`clustersecretstore.yaml`](../deploy/examples/external-secrets/clustersecretstore.yaml)
unchanged (through the fleet repository or with `kubectl apply -f`). It tells
External Secrets how to call the provider:

```yaml
apiVersion: external-secrets.io/v1
kind: ClusterSecretStore
metadata:
  name: vaultwarden
spec:
  provider:
    webhook:
      url: "http://eso-vaultwarden-provider.eso-vaultwarden-provider.svc:8080/v1/secret?key={{ .remoteRef.key }}&property={{ .remoteRef.property }}&namespace={{ .remoteRef.namespace }}"
      headers:
        Authorization: "Bearer {{ .auth.token }}"
      result:
        jsonPath: "$.value"
      secrets:
        - name: auth
          secretRef:
            name: vaultwarden-provider-token
            namespace: external-secrets
            key: token
```

Then ask for a secret. `key` is the item's name or id; `property` is what to
take from it:

```yaml
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata:
  name: database
  namespace: default
spec:
  refreshInterval: 5m
  secretStoreRef:
    kind: ClusterSecretStore
    name: vaultwarden
  target:
    name: database
  data:
    - secretKey: username
      remoteRef:
        key: my-database        # item name or item id
        property: username
    - secretKey: password
      remoteRef:
        key: my-database
        property: password
```

The properties an item offers are listed in
[configuration.md](configuration.md#properties). To copy a whole item, use
`dataFrom.extract`; see
[`externalsecret.yaml`](../deploy/examples/external-secrets/externalsecret.yaml).

## 8. Check that it works

```sh
kubectl get clustersecretstore vaultwarden
kubectl -n default get externalsecret database
kubectl -n default get secret database -o jsonpath='{.data.username}' | base64 -d
```

The ExternalSecret should show `SecretSynced` and `Ready: True`. If it does
not, `kubectl describe externalsecret` shows External Secrets' side and the
provider's log shows the reason for every refused request:

```sh
kubectl -n eso-vaultwarden-provider logs deploy/eso-vaultwarden-provider | grep 'secret request'
```

A change in Vaultwarden reaches Kubernetes after at most the provider's sync
interval (60 seconds by default) plus the ExternalSecret's `refreshInterval`.

## Upgrading

Change `ref.tag` in `source.yaml` to the new version and commit. The manifests
at that tag reference the matching image.

## Without Flux

[`deploy/examples/overlay`](../deploy/examples/overlay) is a complete Kustomize
overlay. Clone the repository, edit `kustomization.yaml` and `policy.yaml`
there, create the Secrets from steps 4 and 5 (and the pull secret from step 3
if your image is in a private registry), and run:

```sh
kubectl apply -k deploy/examples/overlay
```
