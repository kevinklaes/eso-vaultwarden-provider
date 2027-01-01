# Security

This page says what the provider protects, what it cannot protect, and how to
run it carefully. To report a vulnerability, see [SECURITY.md](../SECURITY.md).

## What the provider holds

To serve secrets, the provider must be able to decrypt them. It therefore
holds:

- the service account's **API key** and **master password**, mounted from a
  Kubernetes Secret;
- in memory, the **decrypted keys** of that account and of every organization
  it is a confirmed member of;
- in memory, a **decrypted copy** of every item that account can read.

Anyone who can read the credentials Secret, exec into the pod or read its
memory can read everything the service account can read. Treat the provider's
namespace like the vault itself:

- Use a **dedicated Vaultwarden user** for the provider, never a person's
  account. Give it **Can view** on exactly the collections Kubernetes needs.
  The policy file narrows access further, but the service account's
  permissions are the outer limit.
- Restrict who may read Secrets and exec into pods in the provider's
  namespace.
- Encrypt Secrets at rest in the cluster and keep the credentials out of Git
  unless they are encrypted (SOPS, Sealed Secrets).

Nothing is written to disk. The container runs as a non-root user with a
read-only root filesystem, no capabilities and no Kubernetes API token.

## Who may read what

Every request carries a bearer token that identifies a store in the
[policy file](configuration.md#policy-file). The policy file holds only SHA-256
hashes of the tokens; because tokens are 256 bits of randomness, the hashes
cannot be reversed and the file is safe to commit.

- Tokens are compared in constant time.
- Everything not granted is denied.
- A denied item is answered exactly like a missing one, so a caller cannot
  probe which items exist outside its scope.
- The policy file is checked strictly. An unknown key, a `namespaces` key
  that lists nothing, an empty entry in any list, a namespace pattern with
  anything but `*` and `?` as wildcards, and an organization or collection id
  that is not an id are all errors. A policy file that fails to load never replaces the policy in force.

### Namespaced grants

A grant with `namespaces` trusts the `namespace` parameter of the request.
That parameter is trustworthy only when all of the following hold:

1. The store is a **`ClusterSecretStore`**, written by a cluster
   administrator, whose URL contains
   `namespace={{ .remoteRef.namespace }}`. External Secrets fills this in with
   the namespace of the ExternalSecret and URL-escapes it; ExternalSecret
   authors cannot change it.
2. The store's **token Secret lives in a namespace tenants cannot read**
   (normally `external-secrets`).
3. Tenants **cannot reach the provider directly**, so they cannot send their
   own requests even with a stolen token. The NetworkPolicy in
   [`deploy/base`](../deploy/base/networkpolicy.yaml) admits only the
   `external-secrets` namespace to the API port. It has an effect only if the
   cluster's network plugin enforces NetworkPolicies.

A namespaced `SecretStore` is written by whoever owns that namespace, and its
author chooses the URL. Give such a store its own token and grants *without*
`namespaces`: the token itself is the boundary, and everything it grants is
readable by anyone who can read the token Secret in that namespace.

The provider refuses a request in which `key`, `property` or `namespace`
appears more than once, so that no second copy of a parameter can override the
first.

As with any External Secrets store, whoever may create ExternalSecrets against
a store can read everything that store grants to their namespace. A
`ClusterSecretStore` can additionally be limited with External Secrets' own
[`conditions`](https://external-secrets.io/latest/api/clustersecretstore/).

## Traffic

**Provider to Vaultwarden.** HTTPS with certificate verification, TLS 1.2 or
newer. A private CA is added with `--ca-file`; verification cannot be switched
off. Plain `http://` is refused unless `--allow-http` is set, because the API
key and access token would cross the network in the clear. Redirects are never
followed, so a misbehaving or spoofed server cannot bounce the access token to
another host. The master password is never sent anywhere.

**External Secrets to provider.** Plain HTTP inside the cluster by default,
limited by the NetworkPolicy. On clusters where pod-to-pod traffic is not
otherwise encrypted and the network is not trusted, serve the API over TLS:
mount a certificate, set `--tls-cert-file` and `--tls-key-file`, change the
store URL to `https://` and give External Secrets the CA with the webhook
provider's `caBundle` or `caProvider`.

## What the provider refuses to do

- **Write.** It only ever sends sign-in and read requests to Vaultwarden.
- **Serve an old copy as the truth.** When Vaultwarden could not be reached
  for longer than `--max-stale`, requests fail with 503. External Secrets then
  keeps existing Kubernetes Secrets untouched.
- **Say "does not exist" without being sure.** External Secrets may act on a
  404 by deleting a Secret (depending on `deletionPolicy`). The provider sends
  404 for an item or a property only when the copy is fresh and a check with
  Vaultwarden succeeded, during the request or at most 10 seconds before it.
  For an item that was not found, nothing the caller may read was left
  undecrypted either. A caller to whom nothing is granted gets 404 without a
  check. Every "cannot tell" is a 503; the cases are listed under
  [HTTP API](configuration.md#http-api).
- **Guess.** When several readable items share a name, it returns an error
  instead of picking one.
- **Decrypt weak formats.** Only authenticated encryption (AES-256-CBC with
  HMAC-SHA256, encrypt-then-MAC) is accepted for vault data. Legacy
  unauthenticated formats are rejected. The MAC is checked, in constant time,
  before anything is decrypted, and every failure gives the same error, so
  the answer does not reveal whether the MAC or the padding was wrong.
- **Trust the server with its memory.** The Argon2id memory setting comes from
  the server and unlocking needs that much memory. It is refused above
  `--max-kdf-memory` (256 MiB), and a response larger than
  `--max-response-size` (64 MiB) is refused too, so a hostile or broken
  server cannot make the provider allocate without bound. The container's
  memory limit is sized for both.
- **Accept a page that is not a vault.** A 200 answer without a profile or
  without an item list, such as a proxy's own page, is an error and not an
  empty vault.
- **Log secrets.** Logs contain item keys, property names, namespaces, store
  names and status codes, never values or tokens. Of the Vaultwarden URL they
  show the address, never a login in it. An error in the policy never repeats a
  `tokenHash` or `tokenFile` value, a value that cannot be read, or a key that
  can be a token. Item names do appear in logs; if the names themselves are
  sensitive, address items by id.

## "Hide passwords" is not a boundary

Vaultwarden's **hide passwords** collection permission is enforced by clients:
the server still sends the encrypted password. The provider honours the flag
and withholds `password`, `totp`, an SSH `privateKey`, a card's `number` and
`code`, and custom fields of the type *hidden*, but the service account's keys
could decrypt them. Do not rely on
it to keep a secret from a compromised provider; remove the collection from
the service account instead.

## Rotation

- **Store token:** generate a new token, update the token Secret and the hash
  in the policy. To rotate without an interruption, add the new hash as a
  second store entry with the same grants, switch the token Secret, then remove
  the old entry.
- **API key:** rotate it in the web vault, update the credentials Secret,
  restart the pod.
- **Master password:** change it in the web vault, update the credentials
  Secret, restart the pod. Changing the master password re-encrypts the
  account's keys, so the running provider can no longer sync until it is
  restarted with the new password; do the three steps together.

## Supply chain

- Three dependencies beyond the Go standard library: `golang.org/x/crypto`
  (Argon2id, HKDF, PBKDF2), its dependency `golang.org/x/sys`, and
  `go.yaml.in/yaml/v4` for the policy file.
- The image is built from source by the release workflow on
  `gcr.io/distroless/static`, which has no shell and no package manager.
- No code is taken from Vaultwarden or the Bitwarden clients. The protocol
  implementation was written from the public protocol documentation and from
  observing a test server.

## Known gaps

- There is no rate limiting on the secret API. A caller with network access
  can try tokens as fast as the network allows; with 256-bit random tokens
  this is not a practical attack, and the NetworkPolicy keeps other pods away
  from the port.
- The decrypted vault and the account's keys stay in process memory for the
  life of the pod; serving from memory is the design. Go gives no way to lock
  memory or to reliably wipe it, because the garbage collector may have copied
  a value, so the provider does not pretend to zero keys.
- The actions used by the workflows are pinned by exact version tag and
  recorded, with their commits, in `.github/workflows/actions.lock`, which CI
  checks; they are not referenced by commit hash. Pinning them by hash is
  still open.
- The project has not had an independent security audit.
