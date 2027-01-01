# access-policy Specification

## Purpose

Who may read what. A store token stands for one store of the policy file, and the grants of that store
say which items it may read: per organization, collection, personal vault and Kubernetes namespace.
Everything else is refused, and a refused item looks exactly like one that does not exist.

## Requirements

### Requirement: A token stands for one store

The provider SHALL identify the caller of the secret API by the bearer token in the `Authorization`
header, and SHALL answer only with what the grants of that token's store allow. A GET request without a
bearer token, or with one that belongs to no store, SHALL get 401 with a `WWW-Authenticate: Bearer`
header, whatever state the vault is in. The policy file SHALL give a store's token either as its
SHA-256 hash (`tokenHash`) or as a file that holds it (`tokenFile`).

#### Scenario: Known token

- **GIVEN** a store whose grants cover the item `db`
- **WHEN** `db` is requested with that store's token
- **THEN** the answer is 200 with the value

#### Scenario: No token

- **WHEN** an item is requested without an `Authorization` header
- **THEN** the answer is 401 and holds no value

#### Scenario: Unknown token

- **WHEN** an item is requested with a bearer token that no store has
- **THEN** the answer is 401 and holds no value

#### Scenario: Token sent another way

- **GIVEN** a valid token
- **WHEN** it is sent without the word `Bearer`, or as `Basic`
- **THEN** the answer is 401 with a `WWW-Authenticate: Bearer` header, while `bearer` in any mix of
  upper and lower case is accepted

#### Scenario: Not signed in while the vault cannot be served

- **GIVEN** a copy of the vault that is too old to serve
- **WHEN** an item is requested without a token
- **THEN** the answer is 401, not 503

#### Scenario: Token given as a hash

- **GIVEN** two stores, each with the `tokenHash` of its own token
- **WHEN** a request carries one of the tokens
- **THEN** it is treated as that store, while the hash itself, or the token in other letter case, is not
  accepted as a token

#### Scenario: Token given as a file

- **GIVEN** a store whose `tokenFile` is a path relative to the policy file, and a file that ends in a
  newline
- **WHEN** a request carries the token without the newline
- **THEN** it is treated as that store

### Requirement: What is not granted looks like missing

For an item that the store's grants do not cover, the provider SHALL give exactly the answer that it
gives for an item that does not exist, whether the item is asked for by name or by id.

#### Scenario: Collection not granted

- **GIVEN** a store that may read one collection of an organization
- **WHEN** an item of another collection of that organization is requested by name and by id
- **THEN** status and body are the same as for a key that no item has: 404, "no such item"

#### Scenario: Personal vault not granted

- **GIVEN** a store without `personal: true`
- **WHEN** an item of the service account's personal vault is requested by name and by id
- **THEN** status and body are the same as for a key that no item has

#### Scenario: Organization not granted

- **GIVEN** a store with every collection of one organization
- **WHEN** an item of another organization is requested by name and by id
- **THEN** status, headers and body are the same as for a key that no item has

#### Scenario: Namespace not granted

- **GIVEN** a store whose only grant is limited to namespaces that match `prod-*`
- **WHEN** an item of that grant is requested with the namespace `dev`, by name and by id
- **THEN** status, headers and body are the same as for a key that no item has

### Requirement: Grants per organization, collection and personal vault

A store SHALL be able to read an organization's item only when one of its grants names that
organization by id together with one of the item's collections, or with `"*"` for every collection. It
SHALL be able to read items of the service account's personal vault only through a grant with
`personal: true`. Upper and lower case in ids SHALL make no difference.

#### Scenario: One granted collection is enough

- **GIVEN** an item in two collections, of which the store may read one
- **WHEN** the store's access is decided
- **THEN** the item is allowed

#### Scenario: Every collection of an organization

- **GIVEN** a grant with `collections: ["*"]` for one organization
- **WHEN** items of any of its collections are requested
- **THEN** they are served

#### Scenario: Item in no collection

- **GIVEN** an organization item that is in no collection
- **WHEN** a store with a list of collection ids, and one with `"*"`, ask for it
- **THEN** only the store with `"*"` is allowed

#### Scenario: Personal vault granted

- **GIVEN** a grant with `personal: true`
- **WHEN** an item of the personal vault is requested
- **THEN** it is served

### Requirement: Grants add up

A request SHALL be allowed what all grants that apply to it allow together. A narrower grant SHALL NOT
take away what another grant of the same store gives.

#### Scenario: Wide and narrow grant for one organization

- **GIVEN** a store with a grant for every collection of an organization, followed by one for a single
  collection of it
- **WHEN** an item of another collection is asked for
- **THEN** it is allowed

#### Scenario: Two grants for one namespace

- **GIVEN** two grants that both name the namespace `platform`, for different organizations
- **WHEN** a request carries that namespace
- **THEN** items of both organizations are allowed

### Requirement: Grants limited to namespaces

A grant with `namespaces` SHALL apply only to requests whose `namespace` parameter matches one of its
entries, where `*` stands for any run of characters, `?` for one character, and an entry has to match the
whole name. A grant without `namespaces` SHALL apply to every request. When a request carries no
namespace and every grant of its store is limited to namespaces, the answer SHALL be 400 with a message
that says so.

#### Scenario: Namespace matches

- **GIVEN** a grant limited to `prod-*`
- **WHEN** an item is requested with the namespace `prod-eu`
- **THEN** it is served

#### Scenario: Another namespace

- **GIVEN** a store whose only grant is limited to `prod-*`
- **WHEN** an item is requested with the namespace `dev`
- **THEN** the answer is 404

#### Scenario: No namespace, and every grant is limited

- **GIVEN** a store whose only grant is limited to `prod-*`
- **WHEN** an item is requested without a namespace, or with an empty one
- **THEN** the answer is 400

#### Scenario: No namespace, and one grant is not limited

- **GIVEN** a store with one grant without `namespaces` and others with it
- **WHEN** a request carries no namespace, or one that no grant names
- **THEN** only what the grant without `namespaces` covers is allowed

#### Scenario: Wildcards

- **GIVEN** a grant for `team-*`, `app-?` and `exact`
- **WHEN** requests carry `team-a`, `app-1` and `exact`, and then `xteam-a`, `app-12` and `exactly`
- **THEN** the first three are allowed and the last three are not

### Requirement: An invalid policy is refused as a whole

The provider SHALL accept a policy file only when all of it is valid, and SHALL NOT use the valid part of an
invalid one. For a mistake in a store, the error SHALL give the cause and name the store or the line. Neither
the error nor the log of a failed reload SHALL repeat a value of `tokenHash` or `tokenFile`, a value that
cannot be read or has the wrong type, or a key that does not look like a mistyped name. An empty entry in a
list SHALL be a mistake.

#### Scenario: Unknown key

- **WHEN** a store, a grant or an organization in the file has a key that the policy format does not
  know, such as `namespace` for `namespaces`
- **THEN** the policy is refused

#### Scenario: Namespaces present but empty

- **WHEN** a grant has the key `namespaces` with nothing in it, for example because the last entry was
  commented out
- **THEN** the policy is refused, and the grant is not read as "every namespace"

#### Scenario: Empty entry as the only namespace

- **WHEN** the only entry of `namespaces` has nothing after its dash, for example because the name was
  commented out, or is null, an empty text or only spaces
- **THEN** the policy is refused with an error that gives the line, and the grant is not read as "every
  namespace"

#### Scenario: Empty entry among others

- **WHEN** `namespaces` has an empty entry beside valid ones
- **THEN** the policy is refused with an error that gives the line of the empty entry

#### Scenario: Empty entry in another list

- **WHEN** `stores`, `grants`, `organizations` or `collections` has an empty entry, alone or beside valid ones
- **THEN** the policy is refused with an error that gives the line of the empty entry

#### Scenario: Namespace emptied while the provider runs

- **GIVEN** a running provider with a store whose only grant is limited to the namespace `prod`
- **WHEN** the policy file is replaced by one in which that entry is emptied
- **THEN** the previous policy keeps deciding: a request with the namespace `dev` still gets 404, and one with
  `prod` is still served

#### Scenario: Name in place of an id

- **WHEN** a grant names an organization or a collection by its name
- **THEN** the policy is refused

#### Scenario: Wildcard for organizations

- **WHEN** a grant has `"*"` as the organization id
- **THEN** the policy is refused

#### Scenario: Nothing granted

- **WHEN** a store has no grants, or a grant has neither `personal: true` nor an organization
- **THEN** the policy is refused

#### Scenario: Shared token

- **WHEN** two stores have the same token
- **THEN** the policy is refused

#### Scenario: Unusable token

- **WHEN** a `tokenFile` is missing or holds fewer than 32 characters, or a `tokenHash` is not `sha256:`
  and 64 hex digits
- **THEN** the policy is refused

#### Scenario: The error says where

- **GIVEN** a policy with a mistake in the store `payments`
- **WHEN** it is refused
- **THEN** the error names the store, or the line for an unknown key and for an empty `namespaces`, and
  a token that was pasted in place of its hash is not repeated in it

#### Scenario: Token file that cannot be read

- **GIVEN** a store `payments` whose `tokenFile` is missing or a directory, for example because the token
  itself was written there
- **WHEN** the policy is read at start or on a reload
- **THEN** the error names `payments` and the cause, and holds neither the configured value nor a path made
  from it

#### Scenario: Token that YAML cannot read

- **WHEN** the value of `tokenHash` or `tokenFile` starts with `*`, or has a tag that it does not fit
- **THEN** the policy is refused with an error that gives the line, says what is wrong and does not repeat the
  value

#### Scenario: Value of the wrong type

- **WHEN** a token stands where the format wants a list, a mapping, or true or false
- **THEN** the policy is refused with an error that gives the line and what belongs there, and holds no part
  of the token

#### Scenario: Token as a key

- **WHEN** a token is written as a key, for example because the space after the colon of `tokenHash:` was
  forgotten
- **THEN** the policy is refused with an error that gives the line and does not repeat the key

#### Scenario: Key given twice

- **WHEN** the file, a store, a grant or an organization has the same key twice
- **THEN** the policy is refused with an error that gives the line

#### Scenario: File that is not valid YAML

- **WHEN** the file breaks the rules of YAML, for example with a quote that is never closed
- **THEN** the policy is refused with an error that gives the line where the YAML decoder knows it, and holds
  no part of the file

### Requirement: The policy is reloaded while the provider runs

The provider SHALL read the policy file again every `--policy-reload-interval` and apply a valid file
without a restart. While the file is invalid, the policy that was in force SHALL stay in force, and each
failed attempt SHALL be counted in `eso_vaultwarden_provider_policy_reload_errors_total`.

#### Scenario: Token replaced

- **GIVEN** a running provider
- **WHEN** the policy file is replaced by a valid one with another token for the store
- **THEN** the new token is accepted and the old one no longer is, without a restart

#### Scenario: Broken file

- **GIVEN** a running provider
- **WHEN** the policy file is replaced by an invalid one
- **THEN** the previous policy keeps deciding, and the failure is counted

#### Scenario: File repaired

- **GIVEN** a provider that kept its policy because the file was invalid
- **WHEN** the file becomes valid again
- **THEN** the new policy applies
