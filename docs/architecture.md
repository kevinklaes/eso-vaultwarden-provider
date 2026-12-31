# Architecture

## The pieces

```
                  ┌────────────────────────── eso-vaultwarden-provider ─────────────────────────┐
                  │                                                                             │
  Vaultwarden  ◄──┤  vault.Client ──► vault.Syncer ──► Snapshot ──► server ◄── policy           ├──◄  External Secrets
   (HTTPS)        │  sign in, sync,   poll, refresh    decrypted    GET /v1/secret              │     webhook provider
                  │  decrypt          on miss          items        token → scope → item        │
                  │      │                                                                      │
                  │  bwcrypto: key derivation, AES-CBC+HMAC, RSA-OAEP                           │
                  └─────────────────────────────────────────────────────────────────────────────┘
```

| Package | Responsibility |
| --- | --- |
| `cmd/eso-vaultwarden-provider` | Flags, wiring, HTTP servers, policy reloading, shutdown |
| `internal/bwcrypto` | The Bitwarden encryption formats: key derivation, encrypted strings, RSA key unwrapping |
| `internal/vault` | Talking to Vaultwarden, decrypting the vault into a `Snapshot`, keeping it fresh |
| `internal/policy` | The policy file: tokens, grants, scopes |
| `internal/server` | The HTTP API External Secrets calls, plus health and metrics |
| `internal/metrics` | A minimal Prometheus text exposition |
| `internal/vwtest` | Test-only client that creates accounts, organizations and items on a throwaway Vaultwarden |

## Why a service behind the webhook provider

External Secrets' providers are compiled into the operator; there is no plugin
mechanism for out-of-tree providers. The supported extension point is the
**webhook provider**: External Secrets calls an HTTP endpoint for each
`remoteRef` and extracts the value from the response.

A provider compiled into External Secrets would mean maintaining a fork or
getting the code accepted upstream, and would put the vault's master password
and decrypted contents into the operator's own process. A separate service
keeps that material in one small, isolated pod with its own access policy, and
works with any External Secrets release.

The cost is that the webhook provider is deliberately simple: it cannot list
or search (`dataFrom.find`) and cannot write (`PushSecret`).

## Signing in and decrypting

Vaultwarden never sees plaintext; every client decrypts locally. The provider
does the same:

1. **Sign in** with the service account's personal API key (OAuth2 client
   credentials). The response carries an access token, the account's key
   derivation settings and its encrypted keys.
2. **Derive the master key** from the master password and the account's salt
   with PBKDF2-SHA256 or Argon2id, as the account is configured.
3. **Stretch** the master key with HKDF into an encryption key and a MAC key.
4. **Decrypt the user key** with the stretched key. A failing MAC here means
   the master password is wrong.
5. **Decrypt the account's RSA private key** with the user key.
6. **Unwrap each organization's key** with the RSA private key (RSA-OAEP).
   Organizations hand a member their key when the membership is confirmed.
7. **Decrypt items**: personal items with the user key, organization items
   with the organization's key. Items may carry their own key, encrypted with
   the owner's key; then the fields are encrypted with the item key.

Symmetric encryption is AES-256-CBC with HMAC-SHA256 (encrypt-then-MAC); the
MAC is checked in constant time before anything is decrypted.

The unlocked keys are cached and reused for later syncs as long as the
server's encrypted keys do not change, so the expensive key derivation runs
once per start, not once per sync.

## Keeping the copy fresh

The decrypted vault is held as an immutable `Snapshot` behind an atomic
pointer. Requests read whatever snapshot is current, without locks.

- Every `--sync-interval` (60 s) the syncer asks Vaultwarden for the account's
  **revision date**, a cheap request. Only when it changed is the vault
  downloaded and decrypted again.
- Every `--full-sync-interval` (10 min) the vault is downloaded regardless, as
  a safety net.
- When a request asks for an item that is not in the snapshot, or for a
  property that its item lacks there, the syncer checks for changes **before
  the request is answered**, so something newly added is found without
  waiting for the next poll. Requests that miss at the same time
  share one check, and after a check has finished the next one starts no
  sooner than 10 seconds later; a miss inside that window gets the result of
  the last check. The check does not depend on the request that started it:
  if that caller gives up, the check still finishes (within two minutes) for
  the others.
- Each successful contact with Vaultwarden marks the snapshot as verified.
  When the last verification is older than `--max-stale` (15 min), the API
  answers 503 and the pod turns not ready.

The access token expires after two hours; the client signs in again shortly
before that, or when Vaultwarden answers 401.

### Start-up

The pod is ready once the first sync succeeded. If Vaultwarden is unreachable
at start, the provider retries with growing pauses; the Deployment's startup
probe restarts the container after two minutes without a first sync, so the
pod shows restarts until Vaultwarden answers.

Some failures cannot be cured by retrying: Vaultwarden refuses the API key,
the master password is wrong, or the account's Argon2id memory setting is
above `--max-kdf-memory`. If one of them occurs before the first successful
sync, on the first attempt or a later one, the process exits with the reason
in the log and Kubernetes shows the pod as crash looping. After a first
successful sync the provider keeps running instead, serves the copy it has
until `--max-stale`, and logs the reason, because then the cause is a change
on the server (a rotated key, a changed password) rather than a typo.

## Answering a request

```
GET /v1/secret?key=…&property=…&namespace=…      Authorization: Bearer <token>
```

1. The token is hashed and compared against the policy's stores in constant
   time. No match: 401.
2. A query that cannot be read, lacks the key or gives a parameter twice: 400.
3. The store's grants that apply to the request's namespace are combined into
   a **scope**: personal items or not, and per organization either all
   collections or a set of collection ids.
4. The snapshot must exist and be fresh, else 503.
5. The key is looked up as an item id, then as an exact name, considering
   only items inside the scope, and the property in the item that was found.
   If the item or the property is missing, Vaultwarden is checked once and
   both are looked up again. If the check fails or the copy is too old after
   it: 503. With an empty scope nothing is checked.
6. Still no item: 404, but only if nothing inside the scope was left
   undecrypted, otherwise 503. An item without the property: 404.
7. Several items: 409. Otherwise the property, or all properties, is
   returned.

Any path other than `/v1/secret` is answered with 400, before all of this.

Status codes are chosen for how External Secrets reacts to them: only 404 is
treated as "the secret does not exist". The rule in the code is **404 only
when sure; every "cannot tell" is 503**, so External Secrets never deletes a
Kubernetes Secret because the provider was unsure. An item that failed to
decrypt has no readable name, so while such an item sits inside a store's
scope, a miss in that scope is a 503: the item asked for may be that one.
What lies outside the scope never changes the answer, so the status code does
not leak anything about the rest of the vault.

## Design decisions

**Decrypt in the provider rather than wrap the Bitwarden CLI.** The CLI needs
Node.js, keeps state on disk, has to be unlocked and re-synced explicitly, and
serves the whole vault without authentication. Implementing the read path
directly is a few thousand lines of Go, removes all of that, and makes the access
policy possible.

**One service account, policy in the provider.** Vaultwarden's own
permissions decide what the service account can see; the policy decides which
part of that each store may read. The alternative, one Vaultwarden user per
store, would push the access model into Vaultwarden but needs a master
password and API key per store and a provider instance each.

**Ids in the policy, names in ExternalSecrets.** Organization and collection
names can be changed by any manager; a policy keyed by name could be redirected
by renaming. Items may be addressed by name for convenience, with the id as
the unambiguous form.

**Token hashes in the policy.** The policy is configuration and belongs in
Git. Hashes of high-entropy tokens can be committed; the tokens themselves
exist only in the token Secrets.

**No Prometheus client library.** The six metrics need a few dozen lines of
text formatting. Leaving the library out keeps the dependency tree at three
modules.

**In-memory only, single replica.** A snapshot is rebuilt from Vaultwarden in
seconds at start, so there is nothing worth persisting, and nothing decrypted
ever touches a disk.
