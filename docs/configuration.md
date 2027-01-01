# Configuration

- [Command-line flags](#command-line-flags)
- [Credentials](#credentials)
- [Policy file](#policy-file)
- [Addressing items](#addressing-items)
- [Properties](#properties)
- [External Secrets stores](#external-secrets-stores)
- [HTTP API](#http-api)
- [Health and metrics](#health-and-metrics)

## Command-line flags

Some flags can also be set through an environment variable; the flag wins if
both are given.

| Flag | Environment | Default | Meaning |
| --- | --- | --- | --- |
| `--vaultwarden-url` | `VAULTWARDEN_URL` | *(required)* | Root URL of Vaultwarden, for example `https://vault.example.com`. No `/api` suffix. It may hold a login for a proxy in front of Vaultwarden (`https://user:password@…`), which is sent with the sign-in only; percent-encode special characters in it, for example `/` as `%2F`. |
| `--credentials-dir` | `CREDENTIALS_DIR` | `/etc/eso-vaultwarden-provider/credentials` | Directory with the service account's [credentials](#credentials). |
| `--ca-file` | `VAULTWARDEN_CA_FILE` | | PEM file with the CA that signed Vaultwarden's certificate, when it is not publicly trusted. Added to the system's CAs. |
| `--allow-http` | | `false` | Accept an `http://` Vaultwarden URL. Without TLS, anyone on the network path can read the API key and the access token. |
| `--policy-file` | `POLICY_FILE` | `/etc/eso-vaultwarden-provider/policy/policy.yaml` | The [policy file](#policy-file). |
| `--policy-reload-interval` | | `30s` | How often the policy file is re-read. `0` disables reloading; less than 0 is refused. |
| `--listen-address` | | `:8080` | Address of the secret API. |
| `--ops-listen-address` | | `:8081` | Address of health checks and metrics. |
| `--tls-cert-file`, `--tls-key-file` | | | Serve the secret API over TLS. Both or neither. |
| `--sync-interval` | | `60s` | How often Vaultwarden is asked whether the vault changed. Must be more than 0. |
| `--full-sync-interval` | | `10m` | How often the vault is downloaded even if no change was reported. Must be more than 0. |
| `--max-stale` | | `15m` | Stop answering when the vault could not be confirmed with Vaultwarden for this long. `0` answers from the last copy forever; less than 0 is refused. |
| `--vaultwarden-timeout` | | `60s` | Timeout for one request to Vaultwarden. |
| `--max-kdf-memory` | | `256` | Largest Argon2id memory setting, in MiB, that is accepted for the service account. Vaultwarden reports the setting at sign-in and unlocking needs that much memory, so this bounds what the server can make the provider allocate. Raise it together with the container's memory limit. Has no effect on PBKDF2 accounts. |
| `--max-response-size` | | `64` | Largest response, in MiB, accepted from Vaultwarden. A vault download above it is refused and the previous copy stays in use. |
| `--log-level` | `LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error`. `debug` logs every request, including successful ones. |
| `--log-format` | `LOG_FORMAT` | `json` | `json` or `text`. |
| `--version` | | | Print the version and exit. |

The value of a flag that takes text, such as an address or a path, cannot start
with `--`: the provider takes it for the next flag and refuses to start. Write a
path that does as `./--name`.

In the Kubernetes manifests, `VAULTWARDEN_URL` and `LOG_LEVEL` come from the
ConfigMap `eso-vaultwarden-provider-config`. Other flags are added by patching
the Deployment's `args`, as the components in
[`deploy/components`](../deploy/components) do.

There is one subcommand:

```sh
eso-vaultwarden-provider hash-token < token
```

reads a store token from standard input and prints the `tokenHash` value for
the policy file. It is equivalent to
`echo "sha256:$(sha256sum < token | cut -d' ' -f1)"` for a token file without a
trailing newline.

## Credentials

The provider signs in as one Vaultwarden user. The credentials directory holds
three files, which in Kubernetes are the keys of the Secret
`eso-vaultwarden-provider-credentials`:

| File | Content |
| --- | --- |
| `client-id` | The user's API key id. Starts with `user.`. |
| `client-secret` | The user's API key secret. |
| `master-password` | The user's master password. Needed to decrypt the vault; it is never sent to Vaultwarden. |

A trailing newline is ignored. The files are read once at start; restart the
pod after changing them.

The API key is found in the web vault under
**Settings → Security → Keys → View API key**. Rotating it there invalidates
the old one.

## Policy file

The policy says who may read what. It is YAML and it is checked strictly: an
unknown key, an empty `namespaces` list, an empty entry in any list, an id that
is not an id or a placeholder left in the file is an error, so that a typo
cannot silently drop a restriction or leave a grant that never matches. A file that fails the check
stops the provider at start; at a reload the previous policy stays in force.

```yaml
stores:
  - name: cluster                       # shown in logs and metrics
    tokenHash: "sha256:9f86d0…"         # or tokenFile, see below
    grants:
      - namespaces: ["platform", "platform-*"]
        personal: true
        organizations:
          - id: "0a1b2c3d-…"            # organization id
            collections: ["*"]          # every collection the account sees
      - namespaces: ["payments"]
        organizations:
          - id: "0a1b2c3d-…"
            collections:                # or specific collection ids
              - "4e5f6a7b-…"
```

### Stores

A store is one caller, usually one `SecretStore` or `ClusterSecretStore`.

| Key | Meaning |
| --- | --- |
| `name` | Required, unique. Appears in logs and metrics. |
| `tokenHash` | `sha256:` followed by the hex SHA-256 of the store's bearer token. Safe to commit as long as the token is random. |
| `tokenFile` | Alternative to `tokenHash`: a file containing the token itself, at least 32 characters. A relative path is resolved against the policy file's directory. Useful when the token is mounted from a Secret. |
| `grants` | Required, at least one. |

Exactly one of `tokenHash` and `tokenFile` must be set. Two stores cannot share
a token.

Generate a token and its hash:

```sh
openssl rand -hex 32 | tr -d '\n' > token
echo "sha256:$(sha256sum < token | cut -d' ' -f1)"
```

### Grants

A request may read what the union of all grants that apply to it allows.
Without a matching grant, nothing.

| Key | Meaning |
| --- | --- |
| `namespaces` | Optional. The grant applies only to requests carrying one of these Kubernetes namespaces. An entry is a namespace name and may use the wildcards `*` (any run of characters) and `?` (one character), for example `team-*`. Brackets and other pattern syntax are rejected. Without the key, the grant applies to every request of the store; a key that is present but lists nothing is an error, because it would read as "no namespace" and mean "every namespace". An entry with nothing after its dash (also `- # prod`, `null`, `~` or `""`) is an error for the same reason. |
| `personal` | `true` allows the items in the service account's personal vault. |
| `organizations` | A list of `{id, collections}`. `id` is the organization's id; a name or a wildcard is not accepted. `collections` is a list of collection ids, or `["*"]` for every collection of that organization the service account can read. Ids are the UUIDs from the web vault's address bar; upper and lower case are the same. |

An organization item is allowed when it belongs to at least one granted
collection. A grant must allow something: `personal: true`, at least one
organization, or both.

**Namespaces only mean something for a `ClusterSecretStore`.** The namespace
is passed in the store's URL as `namespace={{ .remoteRef.namespace }}`, which
External Secrets fills in with the namespace of the ExternalSecret. Someone who
writes their own namespaced `SecretStore` controls that URL and could pass any
namespace, so restrict a namespaced store with its own token and grants
without `namespaces` instead. See [security.md](security.md#namespaced-grants).

If every grant of a store has `namespaces` and a request arrives without a
namespace, the answer is status 400 with a message that says so, instead of
"no such item" for everything. That is what a `ClusterSecretStore` whose URL
lost its `&namespace=…` part looks like.

### Reloading

The file is re-read every 30 seconds. An invalid file is reported in the log
and in the metric `eso_vaultwarden_provider_policy_reload_errors_total`, and
the previous policy stays in force. Kubernetes updates a mounted ConfigMap
within about a minute, so a policy change takes effect without a restart.

## Addressing items

`remoteRef.key` is matched in this order:

1. against the **item id**, ignoring case;
2. against the **item name**, exactly and case-sensitively.

Only items the caller may read are considered. If more than one readable item
has the name, the request fails with status 409 and the ExternalSecret reports
an error; use the id, or rename one of the items. Items in the trash are never
served.

Ids are stable when an item is renamed or moved, which makes them the better
choice for anything important. Names are easier to read.

## Properties

`remoteRef.property` selects one value of the item.

| Property | Item type | Value |
| --- | --- | --- |
| `name` | all | The item's name |
| `notes` | all | The notes field |
| `username` | login | |
| `password` | login | |
| `totp` | login | The authenticator key (the seed, not a current code) |
| `uri` | login | The first URI |
| `privateKey` | SSH key | |
| `publicKey` | SSH key | |
| `fingerprint` | SSH key | |
| `cardholderName`, `brand`, `number`, `expMonth`, `expYear`, `code` | card | |
| `title`, `firstName`, `middleName`, `lastName`, `address1`, `address2`, `address3`, `city`, `state`, `postalCode`, `country`, `company`, `email`, `phone`, `ssn`, `username`, `passportNumber`, `licenseNumber` | identity | |
| *any other name* | all | The custom field with that name |
| `fields.<name>` | all | The custom field `<name>`, even if a built-in property has the same name |

Notes:

- Property names are case-sensitive.
- A property that is empty in Vaultwarden does not exist: asking for it gives
  "no such property". A custom field with an empty value exists and is the
  empty string.
- Built-in properties win over custom fields of the same name. Use
  `fields.<name>` to reach the custom field.
- If an item has several custom fields with the same name, the first one is
  used.
- Boolean custom fields have the value `true` or `false`. Linked custom fields
  are ignored.
- When a collection is shared with the service account as **hide passwords**,
  `password`, `totp`, `privateKey`, a card's `number` and `code`, and custom
  fields of the type *hidden* are not served. Everything else on the item is.
- `notes` is served as the text it is. The provider does not parse it; see
  [Several values in one note](#several-values-in-one-note).

Without a property, the response is a map of every property of the item,
which `dataFrom.extract` turns into one key per property:

```yaml
dataFrom:
  - extract:
      key: payments-db
```

### Several values in one note

A common habit is to keep several values in one secure note, as JSON or as
`KEY=value` lines. The provider hands the note over unchanged and External
Secrets does the rest.

A note that holds a JSON object, for example
`{"API_URL": "https://pay.example", "API_KEY": "k-123"}`, becomes one Secret
key per JSON key with `dataFrom.extract` and `property: notes`:

```yaml
dataFrom:
  - extract:
      key: payments-config
      property: notes
```

To pick single values, or for a note in another format, fetch the note once
and take it apart in the target's
[template](https://external-secrets.io/latest/guides/templating/):

```yaml
target:
  template:
    data:
      api-key: "{{ (.config | fromJson).API_KEY }}"
data:
  - secretKey: config
    remoteRef: {key: payments-config, property: notes}
```

Both forms are part of the end-to-end test. Where you have the choice, custom
fields are the simpler home for several values: each field is a property of
its own and needs no parsing.

## External Secrets stores

The provider is used through External Secrets'
[webhook provider](https://external-secrets.io/latest/provider/webhook/).
Complete examples are in
[`deploy/examples/external-secrets`](../deploy/examples/external-secrets).

```yaml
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
            namespace: external-secrets      # ClusterSecretStore only
            key: token
```

- The Secret holding the token must carry the label
  `external-secrets.io/type: webhook`.
- The token must not end in a newline.
- External Secrets escapes `key`, `property` and `namespace` before putting
  them into the URL, so names with spaces or special characters work.
- For a namespaced `SecretStore`, leave out `&namespace=…` and the
  `namespace` of the `secretRef`.
- To reach the provider over TLS, start it with `--tls-cert-file` and
  `--tls-key-file`, use an `https://` URL, and give the store the CA with the
  webhook provider's `caBundle` or `caProvider`. See
  [security.md](security.md).

## HTTP API

```
GET /v1/secret?key=<item id or name>[&property=<name>][&namespace=<namespace>]
Authorization: Bearer <store token>
```

| Status | Body | Meaning |
| --- | --- | --- |
| 200 | `{"value": "…"}` | The property's value |
| 200 | `{"value": {"username": "…", …}}` | Every property, when no `property` was given |
| 400 | `{"error": "…"}` | `key` is missing, a parameter is given more than once, the query cannot be read (percent-encode special characters), the request has no namespace although every grant of the store needs one, or the path is not `/v1/secret` |
| 401 | `{"error": "…"}` | The bearer token is missing or unknown |
| 404 | `{"error": "…"}` | No such item or property within the caller's scope, after a check with Vaultwarden |
| 405 | `{"error": "…"}` | The method is not GET |
| 409 | `{"error": "…"}` | Several readable items share that name |
| 503 | `{"error": "…"}` | The provider cannot tell right now; see below |

An item outside the caller's scope gives exactly the same 404 as an item that
does not exist.

External Secrets reads 404 as "the secret does not exist", and with
`deletionPolicy: Delete` or `Merge` it acts on that. So the provider answers
404 only when it is sure, and 503 whenever it cannot tell. External Secrets
treats 503 as an error, keeps the existing Secret and tries again. The 503
cases are:

- the vault has not been downloaded yet, or the copy could not be confirmed
  with Vaultwarden for longer than `--max-stale`;
- the item is not in the copy, or lacks the property there, and Vaultwarden
  could not be asked whether it was added since (unreachable, or sign-in
  failing);
- the item was not found, but an item the caller may read could not be
  decrypted, or an organization the caller may read is locked. The item asked
  for may be among what could not be read. The provider's log names the items
  and organizations.

After a check with Vaultwarden, its result is used for 10 seconds, so an item
or a property added in that time can still be reported as missing.

Try it from inside the cluster's network (from a pod in the `external-secrets`
namespace if the NetworkPolicy is enforced):

```sh
curl -H "Authorization: Bearer $(cat token)" \
  'http://eso-vaultwarden-provider.eso-vaultwarden-provider.svc:8080/v1/secret?key=payments-db&property=username'
```

## Health and metrics

Served on the operations port (`:8081`) without authentication. They contain
no secret data.

| Path | Purpose |
| --- | --- |
| `/healthz` | The process is alive. |
| `/readyz` | The vault is synced and fresh enough to serve. |
| `/metrics` | Prometheus metrics. |

| Metric | Type | Meaning |
| --- | --- | --- |
| `eso_vaultwarden_provider_requests_total{store,code}` | counter | Secret requests by store and HTTP status. `store` is empty for unauthenticated requests. |
| `eso_vaultwarden_provider_syncs_total{result}` | counter | Vault downloads, `result` is `ok` or `error`. |
| `eso_vaultwarden_provider_items` | gauge | Items in the decrypted copy of the vault. |
| `eso_vaultwarden_provider_undecryptable_items` | gauge | Items skipped because they could not be decrypted. |
| `eso_vaultwarden_provider_last_sync_timestamp_seconds` | gauge | Unix time of the last successful vault download. |
| `eso_vaultwarden_provider_policy_reload_errors_total` | counter | Failed attempts to reload the policy file. |

The vault is downloaded at least every `--full-sync-interval`, so the last
sync timestamp is normally never older than that. Useful alerts:
`time() - eso_vaultwarden_provider_last_sync_timestamp_seconds > 1800`
(Vaultwarden unreachable or sign-in failing), any increase of
`eso_vaultwarden_provider_policy_reload_errors_total` (broken policy file), and
`eso_vaultwarden_provider_undecryptable_items > 0`.
