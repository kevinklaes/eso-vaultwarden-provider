# Troubleshooting

Start with the provider's log. Every refused request and every failed sync is
logged with its reason:

```sh
kubectl -n eso-vaultwarden-provider logs deploy/eso-vaultwarden-provider
```

Successful requests are logged only with `LOG_LEVEL: debug` in the ConfigMap
`eso-vaultwarden-provider-config` (restart the pod after changing it).

External Secrets' view is in the status of the store and the ExternalSecret:

```sh
kubectl describe clustersecretstore vaultwarden
kubectl -n <namespace> describe externalsecret <name>
```

## The provider pod does not start or keeps restarting

| Log message | Cause and fix |
| --- | --- |
| `--vaultwarden-url is required` | The ConfigMap `eso-vaultwarden-provider-config` has no `VAULTWARDEN_URL`. |
| `--vaultwarden-url uses plain http` | Use `https://`, or add the `allow-http` component if plain HTTP is intended. |
| `--vaultwarden-url has an "@" after the host` | The login in the URL has a `/`, `?` or `#` that is not percent-encoded: write `%2F`, `%3F` or `%23`. For an `@` in the path, write `%40`. |
| `credentials: client-id: no such file or directory` | The Secret `eso-vaultwarden-provider-credentials` lacks one of the keys `client-id`, `client-secret`, `master-password`. |
| `client id must be a personal API key id of the form "user.<uuid>"` | `client-id` holds something else, for example an organization API key (`organization.…`) or the email address. Use the key from **Settings → Security → Keys → View API key** of the service account. |
| `sign-in refused (status 400): …` | Vaultwarden rejected the API key. Check `client-id` and `client-secret`, and that the key was not rotated since. The text after the status is Vaultwarden's own message. |
| `cannot unlock account keys: wrong master password` | `master-password` does not match the service account. A trailing newline is ignored, other whitespace is not. |
| `unsupported encryption type: type 7 (account encryption v2)` | The account uses an encryption scheme the provider does not support yet. Use an account created on Vaultwarden. |
| `policy: …` | The policy file is invalid; the message names the store or the line, and the problem. Common ones: `is not an id` (a name, or a placeholder such as `<organization id>`, where an id belongs; copy the id from the web vault's address bar), `namespaces is present but lists nothing` (list namespaces or remove the key), `empty namespace in namespaces` and `empty entry in …` (the entry on that line has nothing after its dash, or only a comment or `null`: write a value or remove the entry), `bad namespace pattern` (only `*` and `?` are wildcards), `unknown key in …; it is not repeated here` (the key on that line can be a token; most often the space after the colon is missing, as in `tokenHash:sha256…`). |
| `the account's Argon2id memory setting is … MiB, above the limit of 256 MiB` | The service account's key derivation uses more memory than the provider accepts by default. Add `--max-kdf-memory=<MiB>` to the Deployment's `args` and raise the container's memory limit by the same amount, or lower the setting for that account in the web vault (**Settings → Security → Keys**). |
| Pod stays in `ContainerCreating`; its events show `secret "eso-vaultwarden-provider-credentials" not found` | Create the credentials Secret (install guide, step 4). |
| `ImagePullBackOff` | The default image is public and needs no pull secret: check that the image tag is a released version, see [The release tag](install-flux.md#the-release-tag). For an override from a private registry, create the pull secret and enable the `private-registry` component (install guide, step 3). |
| `OOMKilled` | The vault is unusually large, or `--max-kdf-memory` or `--max-response-size` was raised without raising the container's memory limit. The default limit of 512 MiB fits the default flags. |
| Restarts every two minutes with `initial sync failed, will retry` in the log | Vaultwarden did not answer during start-up and the startup probe restarted the container. See the next section for the causes. |

## The pod runs but is not ready

`/readyz` says why:

```sh
kubectl -n eso-vaultwarden-provider port-forward deploy/eso-vaultwarden-provider 8081 &
curl -s localhost:8081/readyz
```

| Log message | Cause and fix |
| --- | --- |
| `initial sync failed, will retry` with `dial tcp`, `no such host`, `timeout` | Vaultwarden is not reachable from the pod. Check the URL, DNS and any egress NetworkPolicy. |
| … with `x509: certificate signed by unknown authority` | Vaultwarden's certificate comes from a private CA. Add the `private-ca` component and the CA ConfigMap. |
| … with `unexpected status 404` | The URL points somewhere else, or includes a path. It must be Vaultwarden's root URL. |
| … with `unexpected status 429` | Vaultwarden's login rate limit. It resolves itself; the provider retries with growing pauses. |
| … with `the response is not a vault` | Something answered with status 200 but not with Vaultwarden's data, usually a proxy, a login page or a maintenance page in front of it. Point the URL at Vaultwarden itself. |
| … with `response larger than … bytes` | The vault download exceeds `--max-response-size` (64 MiB). Raise the flag and the memory limit together, or give the service account fewer collections. |
| `sync failed, serving the previous snapshot` | Vaultwarden became unreachable after a successful start, or it now refuses the credentials (a rotated API key, a changed master password; the error says which). The provider keeps answering from its copy for `--max-stale` (15 minutes), then turns not ready. For changed credentials, update the Secret and restart the pod. |

## The store

A webhook store has no connection test, so the store can report ready while
requests still fail; the ExternalSecret tells. If the ExternalSecret's status
complains about the token Secret, that Secret does not exist in the namespace
the store names, lacks the key `token`, or lacks the label
`external-secrets.io/type=webhook`.

## An ExternalSecret does not sync

Find the request in the provider's log (`"msg":"secret request"`). Its
`status` and `reason` say what happened.

| Status | Reason | Cause and fix |
| --- | --- | --- |
| *(no log line)* | | Either the path in the store's URL is not `/v1/secret`: such a request gets 400 and is not logged. Or the request never arrived, because External Secrets cannot reach the provider: check the store's URL and that External Secrets runs in the namespace the NetworkPolicy admits (`external-secrets`). If it runs elsewhere, patch the NetworkPolicy's `namespaceSelector`. |
| 400 | `the request carries no namespace, and every grant of this store is limited to namespaces` | The store's URL lacks `&namespace={{ .remoteRef.namespace }}`. Add it to the `ClusterSecretStore`. For a namespaced `SecretStore`, give its policy entry grants without `namespaces` instead. |
| 400 | `the "…" parameter is given more than once` | The store's URL names `key`, `property` or `namespace` twice. |
| 400 | `the query cannot be read; percent-encode special characters` | The store's URL has a `%` or `;` in its query that is not percent-encoded. |
| 400 | `unknown path: only /v1/secret is served` | The path in the store's URL is wrong. The provider does not log such a request. |
| 401 | `missing bearer token` | The store has no `Authorization` header, or the `secrets` entry in the store is not named `auth`. |
| 401 | `unknown token` | The token Secret and the policy's `tokenHash` do not belong together. Most often the token file had a trailing newline when the hash was computed or when the Secret was created. Regenerate both as in the install guide, step 5. The policy takes up to a minute or two to reload. |
| 404 | `no such item` | See below. |
| 404 | `the item has no such property` | Vaultwarden was asked: the item exists but that property is empty or misspelled. Property names are case-sensitive; check the item in the web vault against [the property table](configuration.md#properties). |
| 409 | `more than one item has that name` | Use the item's id as the key, or rename one item. |
| 503 | `the vault has not been synced yet` / `the copy of the vault is too old` | The provider has no fresh copy; see [The pod runs but is not ready](#the-pod-runs-but-is-not-ready). |
| 503 | `the item is not in the copy of the vault, and Vaultwarden could not be asked whether it exists` | The item is unknown and the check with Vaultwarden failed; the log line `check after a miss failed` has the cause. Existing Secrets are kept. Once Vaultwarden answers again this becomes a 200 or a 404. |
| 503 | `the item has no such property in the copy of the vault, and Vaultwarden could not be asked whether it has one now` | The same for a property: it may have been added since the last check, or its name is misspelled. |
| 503 | `the item was not found, but an item this store may read could not be decrypted …` | See [Items are skipped](#items-are-skipped). |
| 503 | `the item was not found, but an organization this store may read is locked …` | The service account's membership in that organization is not confirmed, so none of its items can be read. An owner or admin confirms it under **Members**. |

The provider answers 404 only when it is sure that the item or the property
does not exist for that store. Whenever it cannot tell, it answers 503, which
External Secrets reports as an error and retries without touching the existing
Secret.

### "no such item" although the item exists

The provider answers the same for an item that does not exist and for one the
caller may not read. Check, in this order:

1. **The name.** It must match exactly, including case and spaces. Try the
   item id instead.
2. **The service account can see the item.** Sign in to the web vault as the
   service account. If the item is not there, the collection is not shared
   with it.
3. **The membership is confirmed.** The start-up log line `vault synced` lists
   `locked_organizations` when an organization's key is missing. An owner or
   admin must confirm the service account under **Members**. (If the store's
   policy covers that organization, the answer is a 503 that says so rather
   than a 404.)
4. **The policy grants it.** The item must be in a collection listed for the
   store (or the organization must have `collections: ["*"]`), or be a
   personal item with `personal: true`. Compare the organization and
   collection ids with the web vault's address bar.
5. **The namespace matches.** If the grant has `namespaces`, the log line's
   `namespace` must match one of the patterns. An empty `namespace` in the log
   means the store URL lacks `&namespace={{ .remoteRef.namespace }}`; when
   every grant of the store has `namespaces`, that request is answered with
   status 400 instead.
6. **The item is not in the trash.**

### The Secret has an old value

A change travels in two steps: the provider notices it within
`--sync-interval` (60 seconds), and External Secrets fetches again after the
ExternalSecret's `refreshInterval`. To force the second step:

```sh
kubectl -n <namespace> annotate externalsecret <name> force-sync=$(date +%s) --overwrite
```

### `dataFrom.find` does not work

External Secrets' webhook provider does not support it. List the items
explicitly with `data` or `dataFrom.extract`.

### A value under "hide passwords" is missing

If the collection is shared with the service account with **hide passwords**,
the provider does not serve the item's `password`, `totp`, SSH `privateKey`,
a card's `number` and `code`, or custom fields of the type *hidden*; asking
for one gives `the item has no such property`. Share the collection with the plain view
permission (**Can view**, called **View items** in newer web vaults) rather
than the variant that hides passwords.

### A secure note with JSON gives one long string

That is intended: `notes` is served as the text it is. Let External Secrets
split it, as shown under
[Several values in one note](configuration.md#several-values-in-one-note).

## Items are skipped

The log line `vault synced, some items could not be decrypted` lists up to 20
item ids. Such an item uses an encryption format the provider does not
support, or is damaged. Opening and saving the item in a current Bitwarden
client re-encrypts it.

Other items are served as usual. What changes is the answer for an item that
is *not found*: an item that could not be decrypted has no readable name, so
it may be the one asked for. While such an item is inside a store's scope,
that store gets 503 instead of 404 for anything it does not find, and
External Secrets keeps the Secrets it already wrote. Stores whose scope does
not include the damaged item are not affected. The metric
`eso_vaultwarden_provider_undecryptable_items` counts these items.

## Flux

```sh
flux get sources git eso-vaultwarden-provider
flux get kustomizations eso-vaultwarden-provider
```

| Message | Cause and fix |
| --- | --- |
| `authentication required` on the GitRepository | The repository is public and needs no credentials. Check `url` in `source.yaml` (GitHub also asks for credentials when a repository does not exist) and remove a leftover `secretRef`. |
| `couldn't find remote ref "refs/tags/…"` | The tag in `source.yaml` does not exist. Use a released version, see [The release tag](install-flux.md#the-release-tag). |
| Kustomization `health check failed` | The Deployment did not become ready within the timeout; see the pod sections above. |
